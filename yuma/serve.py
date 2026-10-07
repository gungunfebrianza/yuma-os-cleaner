"""`yuma serve`: live monitor over HTTP (stdlib only).

A sampler thread takes a quick snapshot every few seconds; the server shows the latest state and
streams it to browsers over Server-Sent Events. By default nothing here can change the machine: only
GET/HEAD are served. With `allow_changes` the /startup page can turn startup apps on and off; those POSTs
need a per-run token, a JSON content type and a matching Origin. The default bind is loopback and the Host
header is checked, so a web page on another origin cannot read the data through DNS rebinding.
"""
import hmac
import json
import secrets
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from yuma.health import compute_health
from yuma.paths import temp_roots
from yuma.policy import Policy, is_paused
from yuma.procs import ProcInfo, find_orphans, kill_group, list_procs
from yuma.snapshot import Snapshot, take_snapshot
from yuma import bootperf
from yuma.memory import (DRIFT_MIN_AGE_S, DRIFT_MIN_BYTES, DRIFT_MIN_POOL, MB, MemTracker, advise, baseline_for,
                         plan_close, protected_pids, ram_by_exe, sample_processes, sample_system, service_map)
from yuma.startup import WinBackend, boot_cost
from yuma.startup_page import STARTUP_PAGE
from yuma.startup_ops import (BUILTIN_PROFILES, apply_profile, delete_profile, load_profiles, profile_names,
                              save_profile, suggestions, toggle, undo)
from yuma.store import Store

SAMPLES_KEPT = 360  # 1 hour at the default 10 s
FAMILY_SAMPLES_KEPT = 120
HEALTH_EVERY_S = 60
ORPHANS_EVERY_S = 30
RATE_WINDOW_S = 600
TOP_FAMILIES = 40
REPORT_TTL_S = 60
STARTUP_TTL_S = 60
STARTUP_EVERY_S = 600
MAX_BODY = 65536
MEM_EVERY_S = 30
MEM_SERVICES_TTL_S = 300
MEM_PRESSURE_PCT = 90
MEM_PRESSURE_COOLDOWN_S = 3600
MEM_LEAK_COOLDOWN_S = 6 * 3600
MEM_COMMIT_PCT = 0.95
MEM_HOURLY_TOP = 8


class LiveState:
    """Everything the page shows. One writer (the sampler), many readers, guarded by a lock."""

    def __init__(self, policy: Policy, roots: list[str] | None = None, interval: float = 10.0,
                 snapshot_fn=take_snapshot, procs_fn=list_procs, store_factory=Store, startup_fn=None,
                 backend=None, allow_changes: bool = False, memory_fn=None, notify=None, kill_fn=kill_group,
                 protect_fn=protected_pids):
        """startup_fn(store) -> list of startup items; None turns the startup page off.
        memory_fn() -> (processes, system memory, {pid: service names}); default samples the machine.
        notify(title, body) is called once per new memory alert (a toast); kill_fn and protect_fn are
        what the dashboard's close-apps action uses."""
        self.notify, self._kill_fn, self._protect_fn = notify, kill_fn, protect_fn
        self.policy, self.interval = policy, interval
        self.startup_fn, self.backend, self.allow_changes = startup_fn, backend or WinBackend(), allow_changes
        self.startup_cost: dict | None = None
        self._startup: list | None = None
        self._startup_at = 0.0
        self._startup_lock = threading.Lock()
        self._change_lock = threading.Lock()
        self.roots = roots if roots is not None else temp_roots()
        self._snapshot_fn, self._procs_fn, self._store_factory = snapshot_fn, procs_fn, store_factory
        self.started = time.time()
        self._lock = threading.Lock()
        self._samples: deque = deque(maxlen=SAMPLES_KEPT)  # (ts, entries, free_bytes)
        self._fam: deque = deque(maxlen=FAMILY_SAMPLES_KEPT)  # (ts, {family: entries})
        self._latest: Snapshot | None = None
        self._sample_ms = 0
        self._orphans: list[dict] = []
        self._orphans_at = 0.0
        self._health: dict | None = None
        self._health_at = 0.0
        self._memory_fn = memory_fn or self._sample_memory
        self._mem = MemTracker()
        self._mem_at = 0.0
        self._mem_view: dict | None = None
        self._services: dict = {}
        self._services_at = 0.0
        self._error = ""
        self.stop = threading.Event()
        self.version = 0  # bumps on every sample, lets streams skip duplicates

    # ---- sampling ----
    def sample_once(self, now: float | None = None) -> None:
        t0 = time.monotonic()
        snap = self._snapshot_fn(self.roots, full=False, now=now)
        ms = int((time.monotonic() - t0) * 1000)
        with self._lock:
            self._latest, self._sample_ms, self._error = snap, ms, ""
            self._samples.append((snap.ts, snap.total_entries, snap.free_bytes))
            self._fam.append((snap.ts, {f: s.entries for f, s in snap.families.items()}))
            self.version += 1
        if snap.ts - self._orphans_at >= ORPHANS_EVERY_S:
            self._refresh_orphans(snap.ts)
        if snap.ts - self._mem_at >= MEM_EVERY_S:  # before health: the score reads the memory view
            self._refresh_memory(snap.ts)
        if snap.ts - self._health_at >= HEALTH_EVERY_S:
            self._refresh_health(snap)

    def _sample_memory(self):
        now = time.time()
        if now - self._services_at > MEM_SERVICES_TTL_S:
            self._services, self._services_at = service_map(), now
        return sample_processes(), sample_system(), self._services

    def _refresh_memory(self, now: float) -> None:
        try:
            store = self._store_factory()
            try:
                procs, system, services = self._memory_fn()
                base = baseline_for(store, procs, system, now)
                view = self._mem.add(now, procs, system, services, baseline=base, startup_items=self._startup)
                view["advice"] = advise(view)
                self._mem_persist(store, view, now)
                self._mem_alerts(store, view, now)
            finally:
                store.close()
        except Exception as e:  # noqa: BLE001 - a process vanishing mid-scan must not stop sampling
            view = self._mem_view
            self._error = f"memory scan failed: {e}"
        with self._lock:
            self._mem_view, self._mem_at = view, now

    @staticmethod
    def _mem_persist(store: Store, view: dict, now: float) -> None:
        """Hourly running sums for the report's peak-hour view."""
        lim = view["commit_limit"]
        groups = {g["name"].lower(): g["rss"] for g in view["groups"][:MEM_HOURLY_TOP]}
        store.mem_hourly_add(now, view["percent"], view["used"], view["commit_total"] / lim if lim else None, groups)

    def _mem_alerts(self, store: Store, view: dict, now: float) -> None:
        """Log findings as events, once per cooldown, and toast each new one when a notifier is set."""
        found = []
        if view["percent"] >= MEM_PRESSURE_PCT:
            top = next((g for g in view["groups"] if not g["system"]), None)
            who = f" Biggest: {top['name']} ({top['rss'] // MB} MB)." if top else ""
            found.append(("mem-pressure", "ram", MEM_PRESSURE_COOLDOWN_S, f"RAM {view['percent']:.0f}% full.{who}", None))
        lim = view["commit_limit"]
        if lim and view["commit_total"] / lim >= MEM_COMMIT_PCT:
            found.append(("mem-commit", "commit", MEM_PRESSURE_COOLDOWN_S,
                          f"Commit charge {view['commit_total'] // MB} of {lim // MB} MB: allocations may start failing.", None))
        for lk in view["leaks"]:
            found.append(("mem-leak", lk["name"].lower(), MEM_LEAK_COOLDOWN_S,
                          f"{lk['name']} grew {lk['growth'] // MB} MB in {lk['span_s'] // 60} min "
                          f"(+{lk['per_hour'] // MB} MB/h)", lk["name"]))
        for sp in view["spikes"]:
            found.append(("mem-spike", sp["name"].lower(), MEM_LEAK_COOLDOWN_S,
                          f"{sp['name']} jumped from {sp['before'] // MB} MB to {sp['now'] // MB} MB "
                          f"in {max(1, sp['span_s'] // 60)} min", sp["name"]))
        sess = view["session"]
        if sess and sess["age_s"] >= DRIFT_MIN_AGE_S and (sess["nonpaged_delta"] >= DRIFT_MIN_POOL
                                                          or sess["unowned_delta"] >= DRIFT_MIN_BYTES):
            found.append(("mem-drift", "session", 12 * 3600,
                          f"Memory no process owns grew {sess['unowned_delta'] // MB} MB (kernel pool "
                          f"{sess['nonpaged_delta'] // MB:+d} MB) in {sess['age_s'] // 3600} h. A reboot resets it.", None))
        for kind, key, cooldown, msg, fam in found:
            if store.recently(kind, key, cooldown, now):
                continue
            store.add_event(kind, msg, key=key, family=fam, ts=now)
            if self.notify:
                threading.Thread(target=self.notify, args=("yuma: memory", msg), daemon=True).start()

    def _refresh_orphans(self, now: float) -> None:
        try:
            found = find_orphans(self._procs_fn(), self.roots, now, self.policy.reap_grace_minutes * 60)
            rows = [{"name": o.name, "count": len(o.procs), "age_h": round(o.age_s / 3600, 2),
                     "procs": [f"{p.name} ({p.pid})" for p in o.procs[:5]]} for o in found]
        except Exception as e:  # noqa: BLE001 - monitoring must not die on a process race
            rows = self._orphans
            self._error = f"orphan scan failed: {e}"
        with self._lock:
            self._orphans, self._orphans_at = rows, now

    def _refresh_health(self, snap: Snapshot) -> None:
        try:
            store = self._store_factory()
            try:
                hist = store.snapshots(since=snap.ts - 14 * 86400)
                runs = store.runs(since=snap.ts - 14 * 86400)
            finally:
                store.close()
            h = compute_health(self.policy, hist + [snap], len(self._orphans), runs, snap.ts,
                               startup=self.startup_cost, memory=self._mem_view)
            value = {"score": h.score, "grade": h.grade,
                     "parts": [{"name": p.name, "penalty": round(p.penalty, 1), "max": p.max_penalty,
                                "detail": p.detail} for p in h.parts]}
        except Exception as e:  # noqa: BLE001
            value = self._health
            self._error = f"health failed: {e}"
        with self._lock:
            self._health, self._health_at = value, snap.ts

    def get_startup(self, refresh: bool = False) -> list | None:
        """Cached startup scan (slow: signatures, boot log). None when startup support is off."""
        if self.startup_fn is None:
            return None
        with self._startup_lock:
            if refresh or self._startup is None or time.time() - self._startup_at > STARTUP_TTL_S:
                store = self._store_factory()
                try:
                    self._startup = self.startup_fn(store)
                finally:
                    store.close()
                self._startup_at = time.time()
                self.startup_cost = boot_cost(self._startup)
            return self._startup

    def _startup_loop(self) -> None:
        """Keeps the cached scan and the health score's startup part fresh, off the sampler thread."""
        while not self.stop.is_set():
            try:
                self.get_startup(refresh=True)
            except Exception as e:  # noqa: BLE001
                with self._lock:
                    self._error = f"startup scan failed: {e}"
            self.stop.wait(STARTUP_EVERY_S)

    def run(self) -> None:
        if self.startup_fn is not None:
            threading.Thread(target=self._startup_loop, daemon=True).start()
        while not self.stop.is_set():
            try:
                self.sample_once()
            except Exception as e:  # noqa: BLE001
                with self._lock:
                    self._error = f"sample failed: {e}"
            self.stop.wait(self.interval)

    # ---- read side ----
    def status(self) -> dict:
        now = time.time()
        with self._lock:
            snap, samples, fam_hist = self._latest, list(self._samples), list(self._fam)
            orphans, health, err, ms = list(self._orphans), self._health, self._error, self._sample_ms
            memory = self._mem_view
        out = {"ts": now, "uptime_s": int(now - self.started), "interval": self.interval, "paused": is_paused(),
               "roots": self.roots, "sample_ms": ms, "error": err, "health": health, "orphans": orphans,
               "startup": self.startup_cost, "memory": memory, "temp": None, "families": [], "samples": [{"ts": t, "entries": e, "free": f} for t, e, f in samples]}
        if snap is not None:
            out["temp"] = {"ts": snap.ts, "entries": snap.total_entries, "free_bytes": snap.free_bytes,
                           "disk_bytes": snap.disk_bytes}
            old_t, old = next(((t, f) for t, f in fam_hist if snap.ts - t <= RATE_WINDOW_S), (snap.ts, {}))
            window = snap.ts - old_t  # oldest sample still inside the window
            fams = []
            for name, st in snap.families.items():
                delta = st.entries - old.get(name, 0) if old else 0
                fams.append({"family": name, "entries": st.entries, "delta": delta, "newest": st.newest,
                             "per_hour": round(delta / window * 3600, 1) if window >= 30 else None})
            fams.sort(key=lambda f: (-abs(f["delta"]), -f["entries"]))
            out["families"] = fams[:TOP_FAMILIES]
            out["window_s"] = int(window)
        try:
            store = self._store_factory()
            try:
                full = store.last_snapshot(full_only=True)
                out["last_full"] = ({"ts": full.ts, "bytes": full.total_bytes, "files": full.total_files}
                                    if full else None)
                out["events"] = store.events(since=now - 2 * 86400, limit=15)
            finally:
                store.close()
        except Exception as e:  # noqa: BLE001
            out["last_full"], out["events"] = None, []
            out["error"] = out["error"] or f"history unavailable: {e}"
        return out


# ---- startup API (pure functions over LiveState, so they are testable without HTTP) ----
def startup_view(state: LiveState, refresh: bool = False) -> dict:
    items = state.get_startup(refresh) or []
    store = state._store_factory()
    try:
        log = [{k: e[k] for k in ("ts", "name", "action", "ok", "dry_run", "undone", "via", "detail")}
               for e in store.startup_log(15)]
        boot = bootperf.summary(store, items=items)
    finally:
        store.close()
    custom = load_profiles()
    profiles = [{"name": n, "builtin": n in BUILTIN_PROFILES,
                 "about": BUILTIN_PROFILES.get(n) or f"saved: {len(custom[n]['enabled'])} on, {len(custom[n]['disabled'])} off"}
                for n in profile_names()]
    return {"allow_changes": state.allow_changes, "admin": state.backend.is_admin(), "ts": time.time(),
            "cost": boot_cost(items), "items": _items_with_ram(state, items), "suggestions": suggestions(items),
            "profiles": profiles, "log": log, "boot": boot}


def _items_with_ram(state: LiveState, items: list) -> list[dict]:
    ram = ram_by_exe(items, state._mem.all_groups)
    out = []
    for i in items:
        d = i.to_dict()
        d["ram"], d["ram_procs"] = ram.get(i.key, (0, 0))
        out.append(d)
    return out


def mem_action(state: LiveState, route: str, body: dict) -> tuple[int, dict]:
    """Close every process of the named apps. Without `execute: true` it only previews."""
    if route != "free":
        return 404, {"error": "unknown action"}
    names = body.get("names")
    if (not isinstance(names, list) or not 1 <= len(names) <= 20
            or not all(isinstance(n, str) and 0 < len(n) <= 80 for n in names)):
        return 400, {"error": "names must be a list of 1-20 exe names"}
    execute = body.get("execute") is True
    with state._change_lock:
        procs, _system, _svc = state._memory_fn()
        plan = plan_close(procs, names, state._protect_fn())
        shown = [{"name": t["name"], "count": t["count"], "rss": t["rss"]} for t in plan["targets"]]
        if not execute:
            return 200, {"dry_run": True, "targets": shown, "refused": plan["refused"], "rss": plan["rss"]}
        done = []
        for t in plan["targets"]:
            info = [ProcInfo(p.pid, 0, p.create_time, p.name) for p in t["procs"]]
            done.append({"name": t["name"], "closed": state._kill_fn(info), "count": t["count"], "rss": t["rss"]})
        store = state._store_factory()
        try:
            for d in done:
                store.add_event("mem-free", f"closed {d['name']}: {d['closed']} of {d['count']} process(es), "
                                            f"{d['rss'] // MB} MB", key=d["name"].lower(), family=d["name"])
        finally:
            store.close()
        state._mem_at = 0.0  # resample soon so the page shows the effect
    return 200, {"dry_run": False, "closed": done, "refused": plan["refused"], "rss": plan["rss"]}


def _changes(body: dict) -> list[tuple[str, bool]]:
    raw = body.get("changes")
    if not isinstance(raw, list) or not raw or len(raw) > 200:
        raise ValueError("changes must be a list of 1-200 {key, enabled}")
    out = []
    for c in raw:
        if not isinstance(c, dict) or not isinstance(c.get("key"), str) or not isinstance(c.get("enabled"), bool):
            raise ValueError("each change needs a string key and a boolean enabled")
        out.append((c["key"], c["enabled"]))
    return out


def startup_action(state: LiveState, route: str, body: dict) -> tuple[int, dict]:
    """Apply one POST. Returns (http status, json body). Protected entries are never forced from here."""
    if state.startup_fn is None:
        return 404, {"error": "startup support is off"}
    dry = bool(body.get("dry_run"))
    with state._change_lock:
        items = state.get_startup(refresh=True) or []
        by_key = {i.key: i for i in items}
        store = state._store_factory()
        try:
            admin = state.backend.is_admin()
            if route in ("toggle", "bulk"):
                if route == "toggle":
                    if not isinstance(body.get("key"), str) or not isinstance(body.get("enabled"), bool):
                        return 400, {"error": "toggle needs a string key and a boolean enabled"}
                    changes = [(body["key"], body["enabled"])]
                else:
                    changes = _changes(body)
                results = []
                for key, want in changes:
                    it = by_key.get(key)
                    if it is None:
                        results.append({"key": key, "name": key, "ok": False, "status": "missing",
                                        "message": "no such startup entry (list is stale, refresh)"})
                        continue
                    results.append(toggle(store, state.backend, it, want, dry_run=dry, via="dashboard",
                                          is_admin=admin).to_dict())
            elif route == "undo":
                n = body.get("count", 1)
                if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 20:
                    return 400, {"error": "count must be 1-20"}
                results = [r.to_dict() for r in undo(store, state.backend, items, n, dry_run=dry, via="dashboard",
                                                     is_admin=admin)]
            elif route == "profile/apply":
                name = body.get("name")
                if name not in profile_names():
                    return 400, {"error": "unknown profile"}
                results = [r.to_dict() for r in apply_profile(store, state.backend, items, name, dry_run=dry,
                                                              via="dashboard", is_admin=admin)]
            elif route in ("profile/save", "profile/delete"):
                name = body.get("name")
                if not isinstance(name, str) or not 1 <= len(name.strip()) <= 40 or name in BUILTIN_PROFILES:
                    return 400, {"error": "profile name must be 1-40 characters and not a built-in name"}
                if route == "profile/save":
                    save_profile(name.strip(), items)
                elif not delete_profile(name):
                    return 400, {"error": "no such saved profile"}
                results = []
            else:
                return 404, {"error": "unknown action"}
        except ValueError as e:
            return 400, {"error": str(e)}
        finally:
            store.close()
        if not dry:
            state.get_startup(refresh=True)
    return 200, {"results": results, "view": startup_view(state)}


class _Handler(BaseHTTPRequestHandler):
    server_version = "yuma"
    state: LiveState
    allowed_hosts: set[str]

    def log_message(self, fmt, *args):  # quiet by default
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                                                    "script-src 'unsafe-inline'; connect-src 'self'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        name = host.rsplit(":", 1)[0] if not host.endswith("]") else host
        return name.strip("[]") in self.allowed_hosts or host in self.allowed_hosts

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._send(403, b"forbidden host", "text/plain")
            return
        url = urlsplit(self.path)
        if url.path == "/":
            page = LIVE_PAGE.replace("__TOKEN__", self.server.token).replace(  # type: ignore[attr-defined]
                "__CHANGES__", "1" if self.state.allow_changes else "0")
            self._send(200, page.encode(), "text/html; charset=utf-8")
        elif url.path == "/startup" and self.state.startup_fn is not None:
            page = STARTUP_PAGE.replace("__TOKEN__", self.server.token).replace(  # type: ignore[attr-defined]
                "__CHANGES__", "1" if self.state.allow_changes else "0")
            self._send(200, page.encode(), "text/html; charset=utf-8")
        elif url.path == "/api/startup" and self.state.startup_fn is not None:
            try:
                view = startup_view(self.state, parse_qs(url.query).get("refresh", ["0"])[0] == "1")
            except Exception as e:  # noqa: BLE001
                self._send(500, json.dumps({"error": f"startup scan failed: {e}"}).encode(), "application/json")
                return
            self._send(200, json.dumps(view).encode(), "application/json")
        elif url.path == "/api/status":
            self._send(200, json.dumps(self.state.status()).encode(), "application/json")
        elif url.path == "/healthz":
            self._send(200, b"ok", "text/plain")
        elif url.path == "/stream":
            self._stream()
        elif url.path == "/report":
            self._report(parse_qs(url.query).get("analyze", ["0"])[0] == "1")
        else:
            self._send(404, b"not found", "text/plain")

    do_HEAD = do_GET  # noqa: N815

    def _method_not_allowed(self) -> None:
        self.send_response(405)
        self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_PUT = do_DELETE = do_PATCH = _method_not_allowed  # noqa: N815

    def do_POST(self) -> None:  # noqa: N802
        url = urlsplit(self.path)
        if not self._host_ok():
            self._send(403, b"forbidden host", "text/plain")
        elif not self.server.allow_changes:  # type: ignore[attr-defined]
            self._method_not_allowed()
        elif url.path.startswith("/api/startup/"):
            self._post_action(startup_action, url.path[len("/api/startup/"):])
        elif url.path.startswith("/api/mem/"):
            self._post_action(mem_action, url.path[len("/api/mem/"):])
        else:
            self._method_not_allowed()

    def _json(self, code: int, data: dict) -> None:
        self._send(code, json.dumps(data).encode(), "application/json")

    def _post_action(self, action, route: str) -> None:
        origin = self.headers.get("Origin")
        if origin and urlsplit(origin).netloc.lower() != (self.headers.get("Host") or "").lower():
            return self._json(403, {"error": "cross-origin request refused"})
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._json(415, {"error": "send application/json"})
        sent = self.headers.get("X-Yuma-Token") or ""
        if not hmac.compare_digest(sent.encode(), self.server.token.encode()):  # type: ignore[attr-defined]
            return self._json(403, {"error": "bad or missing token (reload the page)"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= MAX_BODY:
                return self._json(400, {"error": "body missing or too large"})
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, UnicodeDecodeError):
            return self._json(400, {"error": "body must be a JSON object"})
        try:
            code, data = action(self.state, route, body)
        except Exception as e:  # noqa: BLE001 - never leak a traceback to the browser
            code, data = 500, {"error": f"{type(e).__name__}: {e}"}
        self._json(code, data)

    def _stream(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        if self.command == "HEAD":
            return
        last = -1
        try:
            while not self.state.stop.is_set():
                if self.state.version != last:
                    last = self.state.version
                    self.wfile.write(b"data: " + json.dumps(self.state.status()).encode() + b"\n\n")
                else:
                    self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
                self.state.stop.wait(max(1.0, self.state.interval / 2))
        except (BrokenPipeError, ConnectionError, OSError):
            return

    def _report(self, analyze_now: bool) -> None:
        from yuma.report import collect_report, render_report

        cache = self.server.report_cache  # type: ignore[attr-defined]
        key = "analyze" if analyze_now else "plain"
        with self.server.report_lock:  # type: ignore[attr-defined]
            hit = cache.get(key)
            if not hit or time.time() - hit[0] > REPORT_TTL_S:
                analysis = None
                if analyze_now:
                    from yuma.analyze import analyze
                    analysis = analyze(self.state.roots)
                store = Store()
                try:
                    data = collect_report(store, self.state.policy, days=30, analysis=analysis)
                finally:
                    store.close()
                hit = cache[key] = (time.time(), render_report(data).encode())
        self._send(200, hit[1], "text/html; charset=utf-8")


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:
        """Browsers abort idle preconnects and close tabs mid-stream: that is normal, not an error.
        Anything else still gets the default traceback."""
        if issubclass(sys.exc_info()[0] or Exception, (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


def make_server(state: LiveState, host: str = "127.0.0.1", port: int = 6666,
                extra_hosts: list[str] | None = None) -> ThreadingHTTPServer:
    """Writes are allowed only when state.allow_changes is set."""
    """extra_hosts: Host header names accepted besides loopback (needed when bound beyond loopback)."""
    allowed = {"localhost", "127.0.0.1", "::1", host.lower(), *(h.lower() for h in extra_hosts or [])}
    handler = type("YumaHandler", (_Handler,), {"state": state, "allowed_hosts": allowed})
    srv = _Server((host, port), handler)
    srv.report_cache, srv.report_lock = {}, threading.Lock()  # type: ignore[attr-defined]
    srv.token, srv.allow_changes = secrets.token_urlsafe(24), state.allow_changes  # type: ignore[attr-defined]
    return srv


LIVE_PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>yuma live</title><style>
:root{--bg:#fafaf8;--fg:#1c1c1a;--mut:#6b6b66;--line:#0002;--card:#fff;--ok:#15803d;--bad:#b91c1c;--warn:#b45309;--acc:#2563eb}
@media (prefers-color-scheme:dark){:root{--bg:#151514;--fg:#e8e8e4;--mut:#9a9a93;--line:#fff3;--card:#1e1e1c;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;--acc:#60a5fa}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:980px;margin:0 auto;padding:1rem 16px 3rem}h1{font-size:1.3rem;margin:.6rem 0}h2{font-size:1rem;margin:0 0 .5rem}
.top{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:.5rem}.muted{color:var(--mut)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--bad);margin-right:6px}.dot.live{background:var(--ok)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
section,.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:.8rem 1rem;margin:12px 0}.grid .card{margin:0}
.big{font-size:2rem;line-height:1.1;font-weight:600}.good{color:var(--ok)}.fair{color:var(--warn)}.poor{color:var(--bad)}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:.25rem .4rem;text-align:left;vertical-align:top}
.num{text-align:right;font-variant-numeric:tabular-nums}.up{color:var(--bad)}svg{width:100%;height:60px;display:block}
polyline{fill:none;stroke:var(--acc);stroke-width:2}.bad{color:var(--bad)}.warn{color:var(--warn)}button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:.25rem .55rem;cursor:pointer}button.pri{border-color:var(--acc);color:var(--acc)}.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:.5rem 0}.banner{border-color:var(--warn);color:var(--warn)}a{color:var(--acc)}
.ev{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-word}
</style></head><body><main>
<div class="top"><h1>yuma live</h1><div class="muted"><span id="dot" class="dot"></span><span id="conn">connecting</span>
 &middot; <a href="/startup">startup apps</a> &middot; <a href="/report">report</a> &middot; <a href="/report?analyze=1">report + treemap</a> &middot; <a href="/api/status">json</a></div></div>
<div id="banner" class="card banner" hidden></div>
<div class="grid">
 <div class="card"><div class="muted">Health</div><div id="score" class="big">-</div><div id="grade" class="muted"></div></div>
 <div class="card"><div class="muted">Temp entries</div><div id="entries" class="big">-</div><div id="full" class="muted"></div></div>
 <div class="card"><div class="muted">Disk free</div><div id="free" class="big">-</div><div id="disk" class="muted"></div></div>
 <div class="card"><div class="muted">RAM used</div><div id="ram" class="big">-</div><div id="ramd" class="muted"></div></div>
 <div class="card"><div class="muted">Orphan groups</div><div id="orph" class="big">-</div><div id="samp" class="muted"></div></div>
</div>
<section><h2>Memory: who is eating RAM <span class="muted" id="memsub"></span></h2>
<div id="advice" class="muted"></div><svg id="s2" viewBox="0 0 600 60" preserveAspectRatio="none"></svg>
<table><thead><tr><th></th><th>App</th><th class="num">Procs</th><th class="num">RAM</th><th class="num">Share</th><th class="num">Trend / h</th><th></th></tr></thead><tbody id="mapps"></tbody></table>
<div class="bar" id="mfree" hidden><button id="mprev">Preview closing selected</button><button id="mkill" class="pri">Close selected</button><span class="muted">Closes every process of the app. Unsaved work in it is lost.</span></div>
<div id="mnote"></div>
<div id="mroles" class="ev muted"></div>
<div id="msess" class="muted"></div>
<h2 style="margin-top:.8rem">Started with Windows, holding RAM now</h2>
<table><thead><tr><th>Startup app</th><th>Source</th><th class="num">RAM</th></tr></thead><tbody id="mstart"></tbody></table>
<h2 style="margin-top:.8rem">Biggest single processes</h2>
<table><thead><tr><th>PID</th><th>Name</th><th class="num">RAM</th><th>Hosts</th></tr></thead><tbody id="mprocs"></tbody></table></section>
<section><h2>Temp entries, last hour</h2><svg id="s1" viewBox="0 0 600 60" preserveAspectRatio="none"></svg></section>
<section><h2>Fastest changing families <span class="muted" id="win"></span></h2>
<table><thead><tr><th>Family</th><th class="num">Entries</th><th class="num">Change</th><th class="num">Per hour</th></tr></thead><tbody id="fams"></tbody></table></section>
<section><h2>Health parts</h2><table><tbody id="parts"></tbody></table></section>
<section><h2>Orphan processes</h2><div id="orphs" class="muted">none</div></section>
<section><h2>Recent events</h2><div id="events" class="ev muted">none</div></section>
</main><script>
const TOKEN="__TOKEN__",CHANGES="__CHANGES__"==="1";
const $=id=>document.getElementById(id);
const picked=new Set();
const hb=n=>n>=1073741824?(n/1073741824).toFixed(1)+' GB':n>=1048576?(n/1048576).toFixed(0)+' MB':(n/1024).toFixed(0)+' KB';
const sgn=n=>(n>0?'+':n<0?'-':'')+hb(Math.abs(n));
const ago=t=>{const s=Math.max(0,Date.now()/1000-t);return s<90?Math.round(s)+'s ago':s<5400?Math.round(s/60)+'m ago':(s/3600).toFixed(1)+'h ago'};
function cell(tr,text,cls){const td=document.createElement('td');td.textContent=text;if(cls)td.className=cls;tr.appendChild(td)}
function render(d){
 const t=d.temp;
 $('banner').hidden=!(d.paused||d.error);$('banner').textContent=(d.paused?'PAUSED: automatic actions are off. ':'')+(d.error||'');
 if(d.health){$('score').textContent=d.health.score;$('score').className='big '+d.health.grade;$('grade').textContent=d.health.grade}
 if(t){$('entries').textContent=t.entries.toLocaleString();$('free').textContent=hb(t.free_bytes);$('disk').textContent='of '+hb(t.disk_bytes)}
 $('full').textContent=d.last_full?hb(d.last_full.bytes)+' at last full snapshot ('+ago(d.last_full.ts)+')':'no full snapshot yet';
 $('orph').textContent=d.orphans.length;$('samp').textContent='sampled in '+d.sample_ms+' ms, every '+d.interval+' s';
 $('win').textContent=d.window_s?'(last '+Math.round(d.window_s/60)+' min)':'';
 const tb=$('fams');tb.replaceChildren();
 d.families.forEach(f=>{const tr=document.createElement('tr');cell(tr,f.family);cell(tr,f.entries.toLocaleString(),'num');
  cell(tr,(f.delta>0?'+':'')+f.delta,'num'+(f.delta>0?' up':''));cell(tr,f.per_hour==null?'-':f.per_hour,'num');tb.appendChild(tr)});
 const pt=$('parts');pt.replaceChildren();
 (d.health?d.health.parts:[]).forEach(p=>{const tr=document.createElement('tr');cell(tr,p.name);cell(tr,p.detail);cell(tr,'-'+p.penalty+' / '+p.max,'num');pt.appendChild(tr)});
 const o=$('orphs');o.replaceChildren();if(!d.orphans.length){o.textContent='none'}
 d.orphans.forEach(x=>{const p=document.createElement('div');p.textContent=x.name+': '+x.count+' process(es), '+x.age_h+' h old ('+x.procs.join(', ')+')';o.appendChild(p)});
 const ev=$('events');ev.replaceChildren();if(!d.events.length){ev.textContent='none'}
 d.events.forEach(e=>{const p=document.createElement('div');p.textContent=ago(e.ts)+'  '+e.kind+(e.dry_run?' [dry-run]':'')+'  '+e.message;ev.appendChild(p)});
 renderMem(d.memory);
 const s=d.samples;if(s.length>1){const xs=s.map(a=>a.ts),ys=s.map(a=>a.entries),x0=xs[0],x1=xs[xs.length-1],lo=Math.min(...ys),hi=Math.max(...ys);
  const pts=s.map(a=>((a.ts-x0)/((x1-x0)||1)*600).toFixed(1)+','+(56-(a.entries-lo)/((hi-lo)||1)*52).toFixed(1)).join(' ');
  const svg=$('s1');svg.replaceChildren();const pl=document.createElementNS('http://www.w3.org/2000/svg','polyline');pl.setAttribute('points',pts);svg.appendChild(pl)}
}
function line(svg,pts,fixed){svg.replaceChildren();if(pts.length<2)return;
 const xs=pts.map(a=>a[0]),ys=pts.map(a=>a[1]),x0=xs[0],x1=xs[xs.length-1],lo=fixed?0:Math.min(...ys),hi=fixed?100:Math.max(...ys);
 const pl=document.createElementNS('http://www.w3.org/2000/svg','polyline');
 pl.setAttribute('points',pts.map(a=>((a[0]-x0)/((x1-x0)||1)*600).toFixed(1)+','+(56-(a[1]-lo)/((hi-lo)||1)*52).toFixed(1)).join(' '));svg.appendChild(pl)}
function renderMem(m){
 if(!m){$('ram').textContent='-';return}
 $('ram').textContent=m.percent.toFixed(0)+'%';$('ram').className='big '+(m.percent>=90?'poor':m.percent>=80?'fair':'good');
 $('ramd').textContent=hb(m.used)+' of '+hb(m.total);
 $('memsub').textContent='('+m.proc_count+' processes, page file '+hb(m.swap_used)+' of '+hb(m.swap_total)+(m.commit_limit?', commit '+hb(m.commit_total)+' of '+hb(m.commit_limit):'')+')';
 const ad=$('advice');ad.replaceChildren();
 m.advice.forEach(a=>{const p=document.createElement('div');p.textContent=(a.kind==='bad'?'! ':a.kind==='warn'?'* ':'- ')+a.text;p.className=a.kind==='info'?'':a.kind;ad.appendChild(p)});
 line($('s2'),m.history.map(h=>[h.ts,h.percent]),true);
 const tb=$('mapps');tb.replaceChildren();
 m.groups.forEach(g=>{const tr=document.createElement('tr');const c0=document.createElement('td');
  if(CHANGES&&g.can_close){const cb=document.createElement('input');cb.type='checkbox';cb.checked=picked.has(g.name);
   cb.onchange=()=>{cb.checked?picked.add(g.name):picked.delete(g.name)};c0.appendChild(cb)}tr.appendChild(c0);
  cell(tr,g.name+(g.system?' (system)':''));cell(tr,g.count,'num');cell(tr,hb(g.rss),'num');
  cell(tr,g.share+'%','num');cell(tr,g.per_hour==null?'-':sgn(g.per_hour),'num'+(g.per_hour>52428800?' up':''));cell(tr,g.leak?'possible leak':g.spike?'jumped recently':'','bad');tb.appendChild(tr)});
 $('mfree').hidden=!CHANGES;
 const ro=$('mroles');ro.replaceChildren();
 m.groups.filter(g=>g.roles).slice(0,3).forEach(g=>{const p=document.createElement('div');
  p.textContent=g.name+': '+g.roles.map(r=>r.role+' x'+r.count+' ('+hb(r.rss)+')').join(', ');ro.appendChild(p)});
 const ss=m.session;$('msess').textContent=ss&&ss.age_s>=600?'Since '+ago(ss.since)+' (first sample after boot): memory no process owns '+sgn(ss.unowned_delta)+(ss.nonpaged_delta?', kernel non-paged pool '+sgn(ss.nonpaged_delta):''):'';
 const st=$('mstart');st.replaceChildren();
 m.startup.forEach(s=>{const tr=document.createElement('tr');cell(tr,s.name+(s.count>1?' ('+s.count+' procs)':''));cell(tr,s.source);cell(tr,hb(s.rss),'num');st.appendChild(tr)});
 const pr=$('mprocs');pr.replaceChildren();
 m.procs.forEach(p=>{const tr=document.createElement('tr');cell(tr,p.pid);cell(tr,p.name);cell(tr,hb(p.rss),'num');cell(tr,p.services.join(', '),'muted');pr.appendChild(tr)});
}
async function freeCall(execute){
 if(!picked.size){toast('Tick the apps to close first');return}
 const r=await fetch('/api/mem/free',{method:'POST',headers:{'Content-Type':'application/json','X-Yuma-Token':TOKEN},body:JSON.stringify({names:[...picked],execute})});const d=await r.json();
 if(!r.ok){toast(d.error||'failed');return null}return d}
function toast(msg){$('mnote').textContent=msg}
function summary(d){return d.targets?d.targets.map(t=>t.name+': '+t.count+' process(es), '+hb(t.rss)).join('; '):d.closed.map(t=>t.name+': closed '+t.closed+' of '+t.count).join('; ')}
$('mprev').onclick=async()=>{const d=await freeCall(false);if(d)toast('Would close '+(summary(d)||'nothing')+(d.refused.length?' | refused: '+d.refused.map(x=>x.name+' ('+x.reason+')').join(', '):''))};
$('mkill').onclick=async()=>{const d=await freeCall(false);if(!d||!d.targets.length){if(d)toast('Nothing to close');return}
 if(!confirm('Close '+summary(d)+'?\nUnsaved work in these apps is lost.'))return;
 const e=await freeCall(true);if(e){picked.clear();toast('Closed '+summary(e))}};
function connect(){const es=new EventSource('/stream');
 es.onopen=()=>{$('dot').className='dot live';$('conn').textContent='live'};
 es.onmessage=m=>render(JSON.parse(m.data));
 es.onerror=()=>{$('dot').className='dot';$('conn').textContent='disconnected, retrying'}}
connect();
</script></body></html>
"""
