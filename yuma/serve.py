"""`yuma serve`: live monitor over HTTP (stdlib only).

A sampler thread takes a quick snapshot every few seconds; the server shows the latest state and
streams it to browsers over Server-Sent Events. By default nothing here can change the machine: only
GET/HEAD are served. With `allow_changes` the /startup page can turn startup apps on and off; those POSTs
need a per-run token, a JSON content type and a matching Origin. The default bind is loopback and the Host
header is checked, so a web page on another origin cannot read the data through DNS rebinding.
"""
import gzip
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
HISTORY_EVERY_S = 30
ADAPTIVE_AFTER = 6
ADAPTIVE_MAX_S = 60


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
        self._startup_scan_lock = threading.Lock()
        self._startup_refreshing = False
        self._change_lock = threading.Lock()
        self.roots = roots if roots is not None else temp_roots()
        self._snapshot_fn, self._procs_fn, self._store_factory = snapshot_fn, procs_fn, store_factory
        self.started = time.time()
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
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
        self._last_full: dict | None = None
        self._events: list[dict] = []
        self._history_at = 0.0
        self._effective_interval = interval
        self._stable_samples = 0
        self._sample_fingerprint = None
        self._revisions = {"temp": 0, "memory": 0, "health": 0, "orphans": 0, "history": 0}
        self._resample = False
        self.stop = threading.Event()
        self.version = 0  # bumps on every sample, lets streams skip duplicates
        self._status_cache_ver = -1
        self._status_cache_paused: bool | None = None
        self._status_cache_bytes: bytes = b""
        self._status_cache_at = 0.0
        self._status_ser_lock = threading.Lock()
        self._policy_mtime: float = self._read_policy_mtime()
        self._toast_sem = threading.Semaphore(2)
        self._sse_sem = threading.Semaphore(16)
        self.last_activity = time.monotonic()  # any request; `serve --idle-exit` stops after a quiet spell
        self.open_streams = 0  # live pages connected right now

    def idle_for(self) -> float:
        """Seconds since the last request, 0 while a live page is connected."""
        return 0.0 if self.open_streams > 0 else time.monotonic() - self.last_activity

    @staticmethod
    def _read_policy_mtime() -> float:
        try:
            from yuma.policy import policy_path
            p = policy_path()
            return p.stat().st_mtime if p.exists() else 0.0
        except OSError:
            return 0.0

    def _maybe_reload_policy(self) -> None:
        mt = self._read_policy_mtime()
        if mt and mt != self._policy_mtime:
            try:
                from yuma.policy import load_policy
                new_pol = load_policy()
                with self._lock:
                    self.policy = new_pol
                    self._policy_mtime = mt
            except Exception as e:  # noqa: BLE001
                with self._lock:
                    self._error = f"policy reload failed: {e}"

    def shutdown(self) -> None:
        """Signal stop and wake all waiting sampler and SSE threads immediately."""
        self.stop.set()
        with self._cond:
            self._cond.notify_all()

    # ---- sampling ----
    def sample_once(self, now: float | None = None) -> None:
        self._maybe_reload_policy()
        t0 = time.monotonic()
        snap = self._snapshot_fn(self.roots, full=False, now=now)
        ms = int((time.monotonic() - t0) * 1000)
        with self._cond:
            self._latest, self._sample_ms, self._error = snap, ms, ""
            self._samples.append((snap.ts, snap.total_entries, snap.free_bytes))
            self._fam.append((snap.ts, {f: s.entries for f, s in snap.families.items()}))
            self._revisions["temp"] += 1
        if self.stop.is_set():
            return
        need_orphans = snap.ts - self._orphans_at >= ORPHANS_EVERY_S
        need_mem = snap.ts - self._mem_at >= MEM_EVERY_S
        need_health = snap.ts - self._health_at >= HEALTH_EVERY_S
        need_history = snap.ts - self._history_at >= HISTORY_EVERY_S
        # Capture shared processes BEFORE opening SQLite Store so an early stop never leaks store.
        shared_procs = None
        if need_orphans and need_mem and self._procs_fn is list_procs and not self.stop.is_set():
            from yuma.inventory import ProcessSnapshot
            shared_procs = ProcessSnapshot.capture(stop=self.stop).procs
            if self.stop.is_set():
                return
        # Reuse ONE SQLite Store across all due refreshes in this sample tick.
        store = self._store_factory() if (need_mem or need_health or need_history) else None
        try:
            if need_orphans and not self.stop.is_set():
                self._refresh_orphans(snap.ts, procs=shared_procs)
            if need_mem and not self.stop.is_set():  # before health: the score reads the memory view
                self._refresh_memory(snap.ts, store=store)
            if need_health and not self.stop.is_set():
                self._refresh_health(snap, store=store)
            if need_history and not self.stop.is_set():
                self._refresh_history(snap.ts, store=store)
        finally:
            if store is not None:
                store.close()
        if self.stop.is_set():
            return
        self._update_adaptive_interval(snap)
        # Publish only after every due component has been refreshed.  This prevents an SSE
        # subscriber from serializing a new temp sample with the previous memory/health view.
        with self._cond:
            self.version += 1
            self._cond.notify_all()

    def _update_adaptive_interval(self, snap: Snapshot) -> None:
        """Back off quiet quick scans, returning to the requested interval on activity."""
        fingerprint = (snap.total_entries, tuple(sorted((name, stat.entries) for name, stat in snap.families.items())))
        if fingerprint == self._sample_fingerprint:
            self._stable_samples += 1
        else:
            self._sample_fingerprint, self._stable_samples = fingerprint, 0
            self._effective_interval = self.interval
        if self._stable_samples >= ADAPTIVE_AFTER:
            self._effective_interval = min(ADAPTIVE_MAX_S, max(self.interval, self.interval * 3))

    def request_sample(self) -> None:
        """Wake the sampler after an explicit action instead of waiting through a quiet backoff."""
        with self._cond:
            self._effective_interval = self.interval
            self._resample = True
            self._cond.notify_all()

    def _sample_memory(self):
        now = time.time()
        if now - self._services_at > MEM_SERVICES_TTL_S:
            svcs = service_map(stop=self.stop)
            if self.stop.is_set():
                return [], {}, {}
            self._services, self._services_at = svcs, now
        if self.stop.is_set():
            return [], {}, {}
        procs = sample_processes(stop=self.stop)
        if self.stop.is_set():
            return [], {}, {}
        return procs, sample_system(), self._services

    def _refresh_memory(self, now: float, *, store: Store | None = None) -> None:
        owned = store is None
        err = ""
        try:
            st = self._store_factory() if owned else store
            try:
                procs, system, services = self._memory_fn()
                if self.stop.is_set():
                    return
                base = baseline_for(st, procs, system, now)
                with self._startup_lock:
                    startup_items = self._startup
                with self._lock:
                    view = self._mem.add(now, procs, system, services, baseline=base, startup_items=startup_items)
                view["advice"] = advise(view)
                self._mem_persist(st, view, now)
                self._mem_alerts(st, view, now)
            finally:
                if owned and st is not None:
                    st.close()
        except Exception as e:  # noqa: BLE001 - a process vanishing mid-scan must not stop sampling
            view = self._mem_view
            err = f"memory scan failed: {e}"
        with self._lock:
            self._mem_view, self._mem_at = view, now
            if err:
                self._error = err
            self._revisions["memory"] += 1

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
        new_toasts: list[tuple[str, str]] = []
        new_events: list[dict] = []
        for kind, key, cooldown, msg, fam in found:
            if store.recently(kind, key, cooldown, now):
                continue
            new_events.append({"kind": kind, "message": msg, "key": key, "family": fam, "ts": now})
            new_toasts.append(("yuma: memory", msg))
        store.add_events(new_events)
        if self.notify and new_toasts and self._toast_sem.acquire(blocking=False):
            def _send_toasts(items=new_toasts):
                try:
                    if len(items) == 1:
                        self.notify(items[0][0], items[0][1])
                    else:
                        self.notify(f"yuma: {len(items)} memory alerts", " | ".join(m for _t, m in items))
                finally:
                    self._toast_sem.release()

            threading.Thread(target=_send_toasts, daemon=True).start()

    def _refresh_orphans(self, now: float, *, procs=None) -> None:
        err = ""
        try:
            plist = procs if procs is not None else self._procs_fn()
            found = find_orphans(plist, self.roots, now, self.policy.reap_grace_minutes * 60)
            rows = [{"name": o.name, "count": len(o.procs), "age_h": round(o.age_s / 3600, 2),
                     "procs": [f"{p.name} ({p.pid})" for p in o.procs[:5]]} for o in found]
        except Exception as e:  # noqa: BLE001 - monitoring must not die on a process race
            rows = self._orphans
            err = f"orphan scan failed: {e}"
        with self._lock:
            self._orphans, self._orphans_at = rows, now
            if err:
                self._error = err
            self._revisions["orphans"] += 1

    def _refresh_health(self, snap: Snapshot, *, store: Store | None = None) -> None:
        owned = store is None
        err = ""
        try:
            st = self._store_factory() if owned else store
            try:
                hist = st.snapshots(since=snap.ts - 3 * 86400, totals_only=True)
                runs = st.runs(since=snap.ts - 14 * 86400)
            finally:
                if owned and st is not None:
                    st.close()
            with self._startup_lock:
                scost = self.startup_cost
            with self._lock:
                n_orph = len(self._orphans)
                mview = self._mem_view
            h = compute_health(self.policy, hist + [snap], n_orph, runs, snap.ts,
                               startup=scost, memory=mview)
            value = {"score": h.score, "grade": h.grade,
                     "parts": [{"name": p.name, "penalty": round(p.penalty, 1), "max": p.max_penalty,
                                "detail": p.detail} for p in h.parts]}
        except Exception as e:  # noqa: BLE001
            value = self._health
            err = f"health failed: {e}"
        with self._lock:
            self._health, self._health_at = value, snap.ts
            if err:
                self._error = err
            self._revisions["health"] += 1

    def _refresh_history(self, now: float, force: bool = False, *, store: Store | None = None) -> None:
        """Cache report/event data outside status(), the SSE serialization hot path."""
        if not force and now - self._history_at < HISTORY_EVERY_S:
            return
        owned = store is None
        try:
            st = self._store_factory() if owned else store
            try:
                full = st.last_snapshot(full_only=True)
                last_full = ({"ts": full.ts, "bytes": full.total_bytes, "files": full.total_files}
                             if full else None)
                events = st.events(since=now - 2 * 86400, limit=15)
            finally:
                if owned and st is not None:
                    st.close()
        except Exception as e:  # noqa: BLE001
            with self._lock:
                self._error = self._error or f"history unavailable: {e}"
            return
        with self._lock:
            self._last_full, self._events, self._history_at = last_full, events, now
            self._revisions["history"] += 1

    def get_startup(self, refresh: bool = False) -> list | None:
        """Cached startup scan (slow: signatures, boot log). None when startup support is off."""
        if self.startup_fn is None:
            return None
        now = time.time()
        with self._startup_lock:
            cached = self._startup
            stale = cached is None or now - self._startup_at > STARTUP_TTL_S
            if cached is not None and stale and not refresh and not self._startup_refreshing:
                self._startup_refreshing = True
                threading.Thread(target=self._refresh_startup_background, daemon=True).start()
            if cached is not None and not refresh:
                return cached
            self._startup_refreshing = True
        # Slow enumeration/signature work is serialized but does not hold the cache lock, so
        # readers can continue using the last good view while it runs.
        with self._startup_scan_lock:
            with self._startup_lock:
                already_refreshed = refresh and self._startup is not None and self._startup_at >= now
                cache_is_fresh = (not refresh and self._startup is not None
                                  and time.time() - self._startup_at <= STARTUP_TTL_S)
                if already_refreshed or cache_is_fresh:
                    self._startup_refreshing = False
                    return self._startup
            try:
                store = self._store_factory()
                try:
                    items = self.startup_fn(store)
                finally:
                    store.close()
            finally:
                with self._startup_lock:
                    self._startup_refreshing = False
            with self._startup_lock:
                self._startup, self._startup_at = items, time.time()
                self.startup_cost = boot_cost(items)
                return self._startup

    def _refresh_startup_background(self) -> None:
        try:
            self.get_startup(refresh=True)
        except Exception as e:  # noqa: BLE001
            with self._lock:
                self._error = f"startup scan failed: {e}"
        finally:
            with self._startup_lock:
                self._startup_refreshing = False

    def _startup_loop(self) -> None:
        """Keeps the cached scan and the health score's startup part fresh, off the sampler thread."""
        while not self.stop.is_set():
            try:
                self.get_startup(refresh=True)
            except Exception as e:  # noqa: BLE001
                with self._lock:
                    self._error = f"startup scan failed: {e}"
            self.stop.wait(STARTUP_EVERY_S)

    PRUNE_EVERY_S = 86400.0

    def _maybe_prune(self) -> None:
        """serve writes history on every sample; without `yuma watch` nothing else would ever
        trim it. Coordinated once a day via SQLite metadata."""
        now = time.monotonic()
        if now - getattr(self, "_pruned_at", -self.PRUNE_EVERY_S) < self.PRUNE_EVERY_S:
            return
        self._pruned_at = now
        try:
            store = self._store_factory()
            try:
                store.maybe_prune(keep_days=90, every_s=self.PRUNE_EVERY_S)
            finally:
                store.close()
        except Exception as e:  # noqa: BLE001 - housekeeping must never stop the sampler
            with self._lock:
                self._error = f"history prune failed: {e}"

    def run(self) -> None:
        if self.startup_fn is not None:
            threading.Thread(target=self._startup_loop, daemon=True).start()
        while not self.stop.is_set():
            try:
                self.sample_once()
            except Exception as e:  # noqa: BLE001
                with self._lock:
                    self._error = f"sample failed: {e}"
            if self.stop.is_set():
                break
            self._maybe_prune()
            with self._cond:
                self._cond.wait_for(lambda: self.stop.is_set() or self._resample,
                                    timeout=self._effective_interval)
                self._resample = False

    # ---- read side ----
    def status_bytes(self) -> bytes:
        """Single-flight cached JSON serialization of status(), shared across all SSE subscribers."""
        paused = is_paused()
        now = time.monotonic()
        with self._lock:
            if (self._status_cache_ver == self.version and self._status_cache_paused == paused
                    and self._status_cache_bytes and now - self._status_cache_at < max(1.0, self.interval)):
                return self._status_cache_bytes
        with self._status_ser_lock:
            paused = is_paused()
            now = time.monotonic()
            with self._lock:
                if (self._status_cache_ver == self.version and self._status_cache_paused == paused
                        and self._status_cache_bytes and now - self._status_cache_at < max(1.0, self.interval)):
                    return self._status_cache_bytes
                ver = self.version
            status = self.status(paused=paused)
            payload = json.dumps(status).encode()
            import hashlib

            sig = hashlib.blake2b(json.dumps({k: v for k, v in status.items() if k not in ("ts", "uptime_s")},
                                             sort_keys=True, default=str).encode(), digest_size=12).digest()
            with self._lock:
                if ver >= self._status_cache_ver:
                    self._status_cache_ver = ver
                    self._status_cache_paused = paused
                    self._status_cache_bytes = payload
                    self._status_cache_sig = sig
                    self._status_cache_at = now
                return self._status_cache_bytes

    def status_sig(self) -> bytes:
        """Hash of the last status_bytes() without its clock fields: equal means nothing changed."""
        with self._lock:
            return getattr(self, "_status_cache_sig", b"")

    def status(self, *, paused: bool | None = None) -> dict:
        now = time.time()
        with self._startup_lock:
            scost = self.startup_cost
        with self._lock:
            snap, samples, fam_hist = self._latest, list(self._samples), list(self._fam)
            orphans, health, err, ms = list(self._orphans), self._health, self._error, self._sample_ms
            memory = self._mem_view
            last_full, events, revisions = self._last_full, list(self._events), dict(self._revisions)
        out = {"ts": now, "uptime_s": int(now - self.started), "interval": self.interval,
               "effective_interval": self._effective_interval, "revisions": revisions,
               "paused": is_paused() if paused is None else paused,
               "roots": self.roots, "sample_ms": ms, "error": err, "health": health, "orphans": orphans,
               "startup": scost, "memory": memory, "last_full": last_full, "events": events,
               "temp": None, "families": [], "samples": [{"ts": t, "entries": e, "free": f} for t, e, f in samples]}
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
        return out


# ---- startup API (pure functions over LiveState, so they are testable without HTTP) ----
def startup_view(state: LiveState, refresh: bool = False) -> dict:
    items = state.get_startup(refresh) or []
    with state._startup_lock:
        refreshing, scan_ts = state._startup_refreshing, state._startup_at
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
            "scan_ts": scan_ts, "refreshing": refreshing,
            "cost": boot_cost(items), "items": _items_with_ram(state, items), "suggestions": suggestions(items),
            "profiles": profiles, "log": log, "boot": boot}


def _items_with_ram(state: LiveState, items: list) -> list[dict]:
    with state._lock:
        groups_snap = dict(state._mem.all_groups)
    ram = ram_by_exe(items, groups_snap)
    out = []
    for i in items:
        d = i.to_dict()
        d["ram"], d["ram_procs"] = ram.get(i.key, (0, 0))
        out.append(d)
    return out


def control_action(state: LiveState, route: str, body: dict) -> tuple[int, dict]:
    """Guarded control-plane actions for the local dashboard (pause/resume/quarantine)."""
    from yuma.policy import pause as policy_pause, resume as policy_resume

    with state._change_lock:
        if route == "pause":
            reason = str(body.get("reason") or "paused from dashboard")[:120]
            policy_pause(reason)
            state.request_sample()
            return 200, {"ok": True, "paused": True, "reason": reason}
        if route == "resume":
            existed = policy_resume()
            state.request_sample()
            return 200, {"ok": True, "paused": False, "was_paused": existed}
        if route == "quarantine/purge":
            from yuma.quarantine import purge as q_purge
            days = int(body.get("keep_days", state.policy.keep_days))
            if days < 0 or days > 3650:
                return 400, {"error": "keep_days must be 0-3650"}
            runs, freed = q_purge(days)
            state._refresh_history(time.time(), force=True)
            return 200, {"ok": True, "runs": runs, "bytes_freed": freed}
        return 404, {"error": "unknown control action"}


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
        with state._lock:
            state._mem_at = 0.0  # resample soon so the page shows the effect
        state.request_sample()
        state._refresh_history(time.time(), force=True)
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
        # The dashboard already has a keyed, cached view.  Avoid a full deep rescan before
        # every action; the backend still validates/protects the selected item, then one
        # authoritative scan below refreshes the resulting state.
        items = state.get_startup(refresh=False) or []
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

    def _send_cached(self, body: bytes, ctype: str, *, nonce: str | None = None) -> None:
        """200 with an ETag, or 304 when the client already holds this exact body (the page polls
        /api/status and reloads /report; most answers are the same bytes as last time)."""
        import hashlib

        etag = '"' + hashlib.blake2b(body, digest_size=12).hexdigest() + '"'
        if etag in [t.strip() for t in (self.headers.get("If-None-Match") or "").split(",")]:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            return
        self._send(200, body, ctype, nonce=nonce, extra={"ETag": etag}, cache="no-cache")

    def _send(self, code: int, body: bytes, ctype: str, *, nonce: str | None = None,
              extra: dict | None = None, cache: str = "no-store") -> None:
        compress = (len(body) >= 4096 and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
                    and ctype != "text/event-stream")
        if compress:
            body = gzip.compress(body, compresslevel=5)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if compress:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("X-Content-Type-Options", "nosniff")
        script_src = f"'nonce-{nonce}'" if nonce else "'none'"
        self.send_header("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; "
                                                    f"script-src {script_src}; connect-src 'self'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def setup(self) -> None:
        super().setup()
        # Bound socket I/O so stalled/half-open clients cannot leak handler threads or FDs indefinitely.
        try:
            self.request.settimeout(30.0)
        except OSError:
            pass

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return False
        # Parse IPv6 bracketed hosts ([::1]:8766), bare IPv6 (::1), and host:port cleanly
        if host.startswith("["):
            name = host.split("]", 1)[0].lstrip("[")
        elif host.count(":") == 1:
            name = host.rsplit(":", 1)[0]
        else:
            name = host  # bare IPv6 (e.g. ::1) or bare hostname
        if not (name in self.allowed_hosts or host in self.allowed_hosts):
            return False
        # A loopback Host name is only believable from a loopback client: from the LAN it is a
        # forged header (or DNS rebinding), and the page it unlocks embeds the write token.
        if name in _LOOPBACK_NAMES and not is_loopback(self.client_address[0]):
            return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        self.state.last_activity = time.monotonic()
        if not self._host_ok():
            self._send(403, b"forbidden host", "text/plain")
            return
        url = urlsplit(self.path)
        if url.path == "/":
            nonce = secrets.token_urlsafe(16)
            page = (LIVE_PAGE.replace("__TOKEN__", self.server.token)  # type: ignore[attr-defined]
                    .replace("__CHANGES__", "1" if self.state.allow_changes else "0")
                    .replace("__NONCE__", nonce))
            self._send(200, page.encode(), "text/html; charset=utf-8", nonce=nonce)
        elif url.path == "/startup" and self.state.startup_fn is not None:
            nonce = secrets.token_urlsafe(16)
            page = (STARTUP_PAGE.replace("__TOKEN__", self.server.token)  # type: ignore[attr-defined]
                    .replace("__CHANGES__", "1" if self.state.allow_changes else "0")
                    .replace("__NONCE__", nonce))
            self._send(200, page.encode(), "text/html; charset=utf-8", nonce=nonce)
        elif url.path == "/api/startup" and self.state.startup_fn is not None:
            try:
                view = startup_view(self.state, parse_qs(url.query).get("refresh", ["0"])[0] == "1")
            except Exception as e:  # noqa: BLE001
                self._send(500, json.dumps({"error": f"startup scan failed: {e}"}).encode(), "application/json")
                return
            self._send(200, json.dumps(view).encode(), "application/json")
        elif url.path == "/api/status":
            self._send_cached(self.state.status_bytes(), "application/json")
        elif url.path == "/api/doctor":
            from yuma.doctor import run_doctor
            checks = [{"name": c.name, "status": c.status, "detail": c.detail} for c in run_doctor()]
            self._json(200, {"checks": checks})
        elif url.path == "/api/quarantine":
            from yuma.quarantine import quarantine_health
            self._json(200, quarantine_health(self.state.policy.keep_days))
        elif url.path == "/api/policy":
            pol = self.state.policy
            self._json(200, {
                "paused": is_paused(),
                "max_gb_per_run": pol.max_gb_per_run, "keep_days": pol.keep_days,
                "idle_minutes": pol.idle_minutes, "low_disk_gb": pol.low_disk_gb,
                "scratch_mode": pol.scratch_mode, "caches_mode": pol.caches_mode,
                "rules": [{"match": r.match, "age_days": r.age_days, "mode": r.mode, "reap": r.reap}
                          for r in pol.rules],
            })
        elif url.path == "/healthz":
            self._send(200, b"ok", "text/plain")
        elif url.path == "/stream":
            self._stream()
        elif url.path == "/report":
            self._report(parse_qs(url.query).get("analyze", ["0"])[0] == "1")
        else:
            self._send(404, b"not found", "text/plain")

    do_HEAD = do_GET  # noqa: N815

    def _drain_body(self) -> None:
        """Drain small POST bodies before sending an early error so Windows Winsock does not
        emit TCP RST (WinError 10053) when closing a socket with unread bytes."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if 0 < length <= MAX_BODY:
                self.rfile.read(length)
        except (ValueError, OSError):
            pass

    def _method_not_allowed(self) -> None:
        self._drain_body()
        self.send_response(405)
        self.send_header("Allow", "GET, HEAD")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_PUT = do_DELETE = do_PATCH = _method_not_allowed  # noqa: N815

    def do_POST(self) -> None:  # noqa: N802
        self.state.last_activity = time.monotonic()
        url = urlsplit(self.path)
        if not self._host_ok():
            self._drain_body()
            self._send(403, b"forbidden host", "text/plain")
        elif not self.server.allow_changes:  # type: ignore[attr-defined]
            self._method_not_allowed()
        elif url.path.startswith("/api/startup/"):
            self._post_action(startup_action, url.path[len("/api/startup/"):])
        elif url.path.startswith("/api/mem/"):
            self._post_action(mem_action, url.path[len("/api/mem/"):])
        elif url.path.startswith("/api/control/"):
            self._post_action(control_action, url.path[len("/api/control/"):])
        else:
            self._method_not_allowed()

    def _json(self, code: int, data: dict) -> None:
        self._send(code, json.dumps(data).encode(), "application/json")

    def _post_action(self, action, route: str) -> None:
        origin = self.headers.get("Origin")
        if origin and urlsplit(origin).netloc.lower() != (self.headers.get("Host") or "").lower():
            self._drain_body()
            return self._json(403, {"error": "cross-origin request refused"})
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            self._drain_body()
            return self._json(415, {"error": "send application/json"})
        sent = self.headers.get("X-Yuma-Token") or ""
        if not hmac.compare_digest(sent.encode(), self.server.token.encode()):  # type: ignore[attr-defined]
            self._drain_body()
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
        if not self.state._sse_sem.acquire(blocking=False):
            self._send(503, b"too many concurrent streams", "text/plain")
            return
        with self.state._lock:
            self.state.open_streams += 1
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            if self.command == "HEAD":
                return
            last = -1
            last_sent = 0.0
            last_sig = b""
            try:
                while not self.state.stop.is_set():
                    keepalive_every = max(5.0, self.state._effective_interval)
                    ver = self.state.version
                    if ver != last:
                        last = ver
                        body = self.state.status_bytes()
                        sig = self.state.status_sig()
                        if sig and sig == last_sig:
                            # a new sample that changed nothing but the clock: a few bytes instead of the
                            # whole status, so the page knows it is fresh without re-rendering
                            self.wfile.write(b'event: same\ndata: {"ts":' + str(time.time()).encode() + b"}\n\n")
                        else:
                            last_sig = sig
                            self.wfile.write(b"data: " + body + b"\n\n")
                        self.wfile.flush()
                        last_sent = time.monotonic()
                    elif time.monotonic() - last_sent >= keepalive_every:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        last_sent = time.monotonic()
                    with self.state._cond:
                        if self.state.version == last and not self.state.stop.is_set():
                            remaining = max(0.1, keepalive_every - (time.monotonic() - last_sent))
                            self.state._cond.wait(timeout=remaining)
            except (BrokenPipeError, ConnectionError, TimeoutError, OSError):
                return
        finally:
            with self.state._lock:
                self.state.open_streams -= 1
                self.state.last_activity = time.monotonic()
            self.state._sse_sem.release()

    def _report(self, analyze_now: bool) -> None:
        from yuma.report import collect_report, render_report

        cache = self.server.report_cache  # type: ignore[attr-defined]
        key = "analyze" if analyze_now else "plain"
        # Use separate locks for plain vs analyze so a 30s disk walk never blocks plain /report
        lock = self.server.report_locks[key]  # type: ignore[attr-defined]
        with lock:
            hit = cache.get(key)
            if not hit or time.time() - hit[0] > REPORT_TTL_S:
                analysis = None
                if analyze_now:
                    from yuma.analyze import analyze
                    from yuma.cli import _load_excludes
                    analysis = analyze(self.state.roots, excludes=_load_excludes(None))
                store = self.state._store_factory()
                try:
                    with self.state._startup_lock:
                        scost = self.state.startup_cost
                    with self.state._lock:
                        mview = self.state._mem_view
                    orphs = find_orphans(self.state._procs_fn(), self.state.roots,
                                         grace_s=self.state.policy.reap_grace_minutes * 60)
                    data = collect_report(store, self.state.policy, days=30, analysis=analysis,
                                          orphans=orphs, startup_cost=scost, memory_view=mview)
                finally:
                    store.close()
                nonce = secrets.token_urlsafe(16)
                body = render_report(data).encode().replace(b"<script>", f'<script nonce="{nonce}">'.encode())
                hit = cache[key] = (time.time(), nonce, body)
        self._send_cached(hit[2], "text/html; charset=utf-8", nonce=hit[1])


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:
        """Browsers abort idle preconnects and close tabs mid-stream: that is normal, not an error.
        Anything else still gets the default traceback."""
        if issubclass(sys.exc_info()[0] or Exception, (ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)


_LOOPBACK_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def is_loopback(host: str) -> bool:
    """True for localhost and loopback addresses (127.0.0.0/8, ::1, ::ffff:127.x)."""
    import ipaddress

    h = (host or "").strip("[]").lower()
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def make_server(state: LiveState, host: str = "127.0.0.1", port: int = 8766,
                extra_hosts: list[str] | None = None) -> ThreadingHTTPServer:
    """Writes are allowed only when state.allow_changes is set, and only on a loopback address:
    there is no login, so anyone who can reach the port could close apps or change startup.
    extra_hosts: Host header names accepted besides loopback (needed when bound beyond loopback)."""
    if state.allow_changes and not is_loopback(host):
        raise ValueError(f"--allow-changes needs a loopback address (127.0.0.1, ::1), not {host}: "
                         f"there is no login, so anyone on the network could close apps or change startup")
    allowed = {"localhost", "127.0.0.1", "::1", host.lower(), *(h.lower() for h in extra_hosts or [])}
    handler = type("YumaHandler", (_Handler,), {"state": state, "allowed_hosts": allowed})
    srv = _Server((host, port), handler)
    srv.report_cache = {}  # type: ignore[attr-defined]
    srv.report_lock = threading.Lock()  # type: ignore[attr-defined]
    srv.report_locks = {"plain": threading.Lock(), "analyze": threading.Lock()}  # type: ignore[attr-defined]
    srv.token, srv.allow_changes = secrets.token_urlsafe(24), state.allow_changes  # type: ignore[attr-defined]
    return srv


LIVE_PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="yuma-token" content="__TOKEN__"><meta name="yuma-changes" content="__CHANGES__"><title>yuma live</title><style>
:root{--bg:#fafaf8;--fg:#1c1c1a;--mut:#6b6b66;--line:#0002;--card:#fff;--ok:#15803d;--bad:#b91c1c;--warn:#b45309;--acc:#2563eb;--accfg:#fff}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#151514;--fg:#e8e8e4;--mut:#aaa9a2;--line:#fff3;--card:#1e1e1c;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;--acc:#60a5fa;--accfg:#101827}}
:root[data-theme=dark]{--bg:#151514;--fg:#e8e8e4;--mut:#aaa9a2;--line:#fff3;--card:#1e1e1c;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;--acc:#60a5fa;--accfg:#101827}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:980px;margin:0 auto;padding:1rem 16px 3rem}h1{font-size:1.3rem;margin:.6rem 0}h2{font-size:1rem;margin:0 0 .5rem}
.top{position:sticky;top:0;z-index:5;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:.5rem;background:color-mix(in srgb,var(--bg) 94%,transparent);backdrop-filter:blur(8px);padding:.35rem 0}.muted{color:var(--mut)}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--bad);margin-right:6px}.dot.live{background:var(--ok)}.dot.stale{background:var(--warn)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
section,.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:.8rem 1rem;margin:12px 0}.grid .card{margin:0}.card.jump{cursor:pointer}.card.jump:hover{border-color:var(--acc)}
.big{font-size:2rem;line-height:1.1;font-weight:600;font-variant-numeric:tabular-nums}.good{color:var(--ok)}.fair{color:var(--warn)}.poor{color:var(--bad)}
.tbl-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:.3rem .45rem;text-align:left;vertical-align:top}
tbody tr:hover td{background:color-mix(in srgb,var(--fg) 4%,transparent)}
.num{text-align:right;font-variant-numeric:tabular-nums}.up{color:var(--bad)}
.chart-wrap{position:relative}svg{width:100%;height:64px;display:block}
polyline{fill:none;stroke:var(--acc);stroke-width:2}.threshold{stroke:var(--warn);stroke-width:1;stroke-dasharray:4 4;opacity:.55}.chart-dot{fill:var(--acc);stroke:var(--card);stroke-width:2}.crosshair{stroke:var(--mut);stroke-width:1;opacity:.5}
.tip{font-size:12px;color:var(--mut);min-height:1.2em;font-variant-numeric:tabular-nums}
.bad{color:var(--bad)}.warn{color:var(--warn)}
button,select{min-height:36px;font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:7px;padding:.35rem .7rem;cursor:pointer}
button:disabled{opacity:.45;cursor:not-allowed}button.pri{border-color:var(--acc);background:var(--acc);color:var(--accfg);font-weight:600}button.danger{border-color:var(--bad);background:var(--bad);color:#fff;font-weight:600}
:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:.5rem 0}
.confirm-bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;background:color-mix(in srgb,var(--bad) 8%,var(--card));border:1px solid var(--bad);border-radius:8px;padding:.55rem .8rem;margin:.5rem 0}
.confirm-bar[hidden]{display:none}
.banner{border-color:var(--warn);color:var(--warn)}a{color:var(--acc)}.tag{display:inline-block;border:1px solid currentColor;border-radius:999px;padding:.05rem .45rem;font-size:11px;font-weight:600}.tag.bad{color:var(--bad)}.tag.warn{color:var(--warn)}
.ev{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-word}
@media(max-width:680px){main{padding-inline:10px}.top{align-items:flex-start}.top .links{width:100%}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}button{min-height:44px}.tbl-wrap{overflow:visible}.tbl-wrap table,.tbl-wrap tbody{display:block}.tbl-wrap thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}.tbl-wrap tr{display:block;border:1px solid var(--line);border-radius:8px;padding:.35rem;margin:.5rem 0}.tbl-wrap td{display:grid;grid-template-columns:7rem minmax(0,1fr);gap:.5rem;border:0;text-align:left;padding:.25rem .4rem;word-break:break-word}.tbl-wrap td::before{content:attr(data-label);color:var(--mut);font-size:12px;font-weight:600}}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
</style></head><body><main>
<div class="top"><h1>yuma live</h1><div class="muted links"><span id="dot" class="dot"></span><span id="conn">Connecting</span>
 <span id="fresh"></span>
 &middot; <button id="pause-btn" type="button">Freeze display</button><button id="retry" type="button" hidden>Retry now</button><select id="theme" aria-label="Color theme"><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select>
 &middot; <a href="/startup">startup apps</a> &middot; <a href="/report">report</a> &middot; <a href="/report?analyze=1">report + treemap</a> &middot; <a href="/api/status">json</a></div></div>
<div id="banner" class="card banner" role="status" aria-live="polite" hidden></div>
<div class="grid">
 <div class="card jump" data-target="health-sec" tabindex="0" role="link"><div class="muted">Health</div><div id="score" class="big">Loading…</div><div id="grade" class="muted"></div></div>
 <div class="card jump" data-target="temp-sec" tabindex="0" role="link"><div class="muted">Temp entries</div><div id="entries" class="big">Loading…</div><div id="full" class="muted"></div></div>
 <div class="card jump" data-target="temp-sec" tabindex="0" role="link"><div class="muted">Disk free</div><div id="free" class="big">Loading…</div><div id="disk" class="muted"></div></div>
 <div class="card jump" data-target="memory-sec" tabindex="0" role="link"><div class="muted">RAM used</div><div id="ram" class="big">Loading…</div><div id="ramd" class="muted"></div></div>
 <div class="card jump" data-target="orphan-sec" tabindex="0" role="link"><div class="muted">Orphan groups</div><div id="orph" class="big">Loading…</div><div id="samp" class="muted"></div></div>
</div>
<section id="control-sec"><h2>Control plane: watch, doctor, quarantine &amp; policy</h2>
<div class="bar" id="ctrl-bar">
 <span id="ctrl-watch" class="muted">Watch: loading…</span>
 <button id="ctrl-pause-btn" type="button" hidden>Pause watch</button>
 <button id="ctrl-purge-btn" type="button" class="danger" hidden>Purge quarantine</button>
 <button id="ctrl-refresh" type="button">Refresh diagnostics</button>
 <span id="ctrl-msg" class="muted" role="status" aria-live="polite"></span>
</div>
<div id="ctrl-diag" class="muted" style="font-size:13px"></div>
</section>
<section id="memory-sec"><h2>Memory: who is eating RAM <span class="muted" id="memsub"></span></h2>
<div id="advice" class="muted"></div>
<div class="chart-wrap"><svg id="s2" viewBox="0 0 600 64" preserveAspectRatio="none"></svg><div id="t2" class="tip"></div></div>
<div class="tbl-wrap"><table><thead><tr><th></th><th>App</th><th class="num">Procs</th><th class="num">RAM</th><th class="num">Share</th><th class="num">Trend / h</th><th></th></tr></thead><tbody id="mapps"></tbody></table></div>
<div class="bar" id="mfree" hidden><strong id="mselected">0 selected</strong><button id="mprev" disabled>Preview closing selected</button><button id="mkill" class="danger" disabled>Close selected</button><span class="muted">Closes every process of the app. Unsaved work in it is lost.</span></div>
<div id="mpreview" class="confirm-bar" role="status" aria-live="polite" hidden></div>
<div id="mconfirm" class="confirm-bar" role="region" aria-live="polite" hidden>
 <span id="mconfirm-msg" style="flex:1"></span>
 <button id="mconfirm-go" class="danger">Confirm close</button>
 <button id="mconfirm-no">Cancel</button>
</div>
<div id="mnote" role="status" aria-live="polite"></div>
<div id="mroles" class="ev muted"></div>
<div id="msess" class="muted"></div>
<h2 style="margin-top:.8rem">Started with Windows, holding RAM now</h2>
<div class="tbl-wrap"><table><thead><tr><th>Startup app</th><th>Source</th><th class="num">RAM</th></tr></thead><tbody id="mstart"></tbody></table></div>
<h2 style="margin-top:.8rem">Biggest single processes</h2>
<div class="tbl-wrap"><table><thead><tr><th>PID</th><th>Name</th><th class="num">RAM</th><th>Hosts</th></tr></thead><tbody id="mprocs"></tbody></table></div></section>
<section id="temp-sec"><h2>Temp entries, last hour</h2>
<div class="chart-wrap"><svg id="s1" viewBox="0 0 600 64" preserveAspectRatio="none"></svg><div id="t1" class="tip"></div></div></section>
<section><h2>Fastest changing families <span class="muted" id="win"></span></h2>
<div class="tbl-wrap"><table><thead><tr><th>Family</th><th class="num">Entries</th><th class="num">Change</th><th class="num">Per hour</th></tr></thead><tbody id="fams"></tbody></table></div></section>
<section id="health-sec"><h2>Health parts</h2><div class="tbl-wrap"><table><tbody id="parts"></tbody></table></div></section>
<section id="orphan-sec"><h2>Orphan processes</h2><div id="orphs" class="muted">none</div></section>
<section><h2>Recent events</h2><div id="events" class="ev muted">none</div></section>
<section id="safety-sec"><details><summary><strong>Why automatic actions are safe</strong></summary>
<ul class="muted" style="margin:.5rem 0 0;padding-left:1.2rem">
<li>Nothing acts without a rule: unmatched temp entries are observe-only. The PAUSE switch stops every kill, quarantine and delete.</li>
<li>Quarantine and delete run only when you are idle, the disk is low, at logon, or when you force a tick; otherwise they become suggestions.</li>
<li>A file is removed only if it is still the one the scan saw (device, inode, ctime) in the folder the scan saw: a folder swapped for a link makes it &ldquo;locked&rdquo;, never followed.</li>
<li>Anything a process has open, maps into memory, or works inside is kept (Restart Manager on Windows, libproc on macOS, /proc on Linux).</li>
<li>Files must be older than the rule's age; each run is capped (max_gb_per_run) and skipped when it would free less than min_gain_mb.</li>
<li>Quarantine only renames; restore never overwrites. Every real delete is in the audit log, and every action in <code>yuma history</code>.</li>
</ul></details></section>
</main><script nonce="__NONCE__">
const TOKEN="__TOKEN__",CHANGES="__CHANGES__"==="1";
const $=id=>document.getElementById(id);
const picked=new Set();
let es=null,streamPaused=false,lastData=null,lastRecvAt=0,expectedInterval=10,isLive=false,lastRev={};
const hb=n=>n>=1073741824?(n/1073741824).toFixed(1)+' GB':n>=1048576?(n/1048576).toFixed(0)+' MB':(n/1024).toFixed(0)+' KB';
const sgn=n=>(n>0?'+':n<0?'-':'')+hb(Math.abs(n));
const ago=t=>{const s=Math.max(0,Date.now()/1000-t);return s<90?Math.round(s)+'s ago':s<5400?Math.round(s/60)+'m ago':(s/3600).toFixed(1)+'h ago'};
function setCell(td,text,cls){if(td.textContent!==String(text))td.textContent=text;const c=cls||'';if(td.className!==c)td.className=c}
function syncTable(tb,rows,keyFn,fillRow){
 const existing=new Map();
 Array.from(tb.children).forEach(tr=>{if(tr.dataset.k)existing.set(tr.dataset.k,tr)});
 const ordered=[];
 rows.forEach(item=>{
  const k=String(keyFn(item));
  let tr=existing.get(k);
  if(!tr){tr=document.createElement('tr');tr.dataset.k=k}
  else existing.delete(k);
  fillRow(tr,item);
  ordered.push(tr);
 });
 existing.forEach(tr=>tr.remove());
 ordered.forEach((tr,idx)=>{if(tb.children[idx]!==tr)tb.insertBefore(tr,tb.children[idx]||null)});
}
function ensureCells(tr,n){while(tr.children.length<n)tr.appendChild(document.createElement('td'))}
function labelCells(tr,labels){labels.forEach((label,i)=>{if(tr.children[i])tr.children[i].dataset.label=label})}
function svgNode(tag,cls){const n=document.createElementNS('http://www.w3.org/2000/svg',tag);if(cls)n.setAttribute('class',cls);return n}
function drawChart(svg,tipEl,pts,fixed,fmtVal){
 if(pts.length<2){svg.replaceChildren();tipEl.textContent='Waiting for two samples…';return}
 const xs=pts.map(a=>a[0]),ys=pts.map(a=>a[1]),x0=xs[0],x1=xs[xs.length-1];
 const lo=fixed?0:Math.min(...ys),hi=fixed?100:Math.max(...ys);
 let pl=svg.querySelector('polyline');if(!pl){svg.replaceChildren();
  if(fixed)[80,90].forEach(v=>{const line=svgNode('line','threshold');line.setAttribute('x1','0');line.setAttribute('x2','600');line.setAttribute('y1',String(58-v/100*52));line.setAttribute('y2',String(58-v/100*52));svg.appendChild(line)});
  pl=svgNode('polyline');svg.appendChild(pl);const cross=svgNode('line','crosshair');cross.hidden=true;svg.appendChild(cross);
  const dot=svgNode('circle','chart-dot');dot.setAttribute('r','4');dot.hidden=true;svg.appendChild(dot)}
 pl.setAttribute('points',pts.map(a=>((a[0]-x0)/((x1-x0)||1)*600).toFixed(1)+','+(58-(a[1]-lo)/((hi-lo)||1)*52).toFixed(1)).join(' '));
 const baseTxt='min '+fmtVal(Math.min(...ys))+' \u00b7 max '+fmtVal(Math.max(...ys));
 tipEl.textContent=baseTxt;
 svg.onmousemove=e=>{if(drawChart.raf)cancelAnimationFrame(drawChart.raf);drawChart.raf=requestAnimationFrame(()=>{const r=svg.getBoundingClientRect();if(!r.width)return;
  const frac=Math.max(0,Math.min(1,(e.clientX-r.left)/r.width));
  const idx=Math.round(frac*(pts.length-1)),pt=pts[idx];
  if(pt){const x=(pt[0]-x0)/((x1-x0)||1)*600,y=58-(pt[1]-lo)/((hi-lo)||1)*52;
   const cross=svg.querySelector('.crosshair'),dot=svg.querySelector('.chart-dot');cross.hidden=false;cross.setAttribute('x1',x);cross.setAttribute('x2',x);cross.setAttribute('y1','4');cross.setAttribute('y2','60');dot.hidden=false;dot.setAttribute('cx',x);dot.setAttribute('cy',y);
   tipEl.textContent=new Date(pt[0]*1000).toLocaleTimeString()+': '+fmtVal(pt[1])+'  ('+baseTxt+')'}})};
 svg.onmouseleave=()=>{tipEl.textContent=baseTxt;const cross=svg.querySelector('.crosshair'),dot=svg.querySelector('.chart-dot');if(cross)cross.hidden=true;if(dot)dot.hidden=true};
}
function render(d){
 lastData=d;expectedInterval=d.effective_interval||d.interval||10;
 const rev=d.revisions||{},changed={temp:lastRev.temp!==rev.temp,memory:lastRev.memory!==rev.memory,health:lastRev.health!==rev.health,orphans:lastRev.orphans!==rev.orphans,history:lastRev.history!==rev.history};lastRev={...rev};
 const t=d.temp;
 $('banner').hidden=!(d.paused||d.error);$('banner').textContent=(d.paused?'PAUSED: automatic actions are off. ':'')+(d.error||'');
 if(changed.health&&d.health){$('score').textContent=d.health.score;$('score').className='big '+d.health.grade;$('grade').textContent=d.health.grade;
  syncTable($('parts'),d.health.parts||[],p=>p.name,(tr,p)=>{ensureCells(tr,3);setCell(tr.children[0],p.name);setCell(tr.children[1],p.detail);setCell(tr.children[2],'-'+p.penalty+' / '+p.max,'num');labelCells(tr,['Part','Detail','Penalty'])})}
 if(changed.temp&&t){$('entries').textContent=t.entries.toLocaleString();$('free').textContent=hb(t.free_bytes);$('disk').textContent='of '+hb(t.disk_bytes);
  $('samp').textContent='sampled in '+d.sample_ms+' ms, every '+expectedInterval+' s';$('win').textContent=d.window_s?'(last '+Math.round(d.window_s/60)+' min)':'';
 syncTable($('fams'),d.families,f=>f.family,(tr,f)=>{
  ensureCells(tr,4);
  setCell(tr.children[0],f.family);setCell(tr.children[1],f.entries.toLocaleString(),'num');
  setCell(tr.children[2],(f.delta>0?'+':'')+f.delta,'num'+(f.delta>0?' up':''));
  setCell(tr.children[3],f.per_hour==null?'-':f.per_hour,'num');
  labelCells(tr,['Family','Entries','Change','Per hour']);
 });
  drawChart($('s1'),$('t1'),(d.samples||[]).map(a=>[a.ts,a.entries]),false,v=>Math.round(v).toLocaleString()+' entries')}
 if(changed.orphans){$('orph').textContent=d.orphans.length;const o=$('orphs');o.replaceChildren();if(!d.orphans.length){o.textContent='No orphan process groups.'}
  d.orphans.forEach(x=>{const p=document.createElement('div');p.textContent=x.name+': '+x.count+' process(es), '+x.age_h+' h old ('+x.procs.join(', ')+')';o.appendChild(p)})}
 if(changed.history){$('full').textContent=d.last_full?hb(d.last_full.bytes)+' at last full snapshot ('+ago(d.last_full.ts)+')':'No full snapshot yet — run `yuma snapshot`.';
  const ev=$('events');ev.replaceChildren();if(!d.events.length){ev.textContent='No recent events.'}d.events.forEach(e=>{const p=document.createElement('div');p.textContent=ago(e.ts)+'  '+e.kind+(e.dry_run?' [dry-run]':'')+'  '+e.message;ev.appendChild(p)})}
 if(changed.memory)renderMem(d.memory);
}
function renderMem(m){
 if(!m){$('ram').textContent='Waiting…';return}
 $('ram').textContent=m.percent.toFixed(0)+'%';$('ram').className='big '+(m.percent>=90?'poor':m.percent>=80?'fair':'good');
 $('ramd').textContent=hb(m.used)+' of '+hb(m.total);
 $('memsub').textContent='('+m.proc_count+' processes, page file '+hb(m.swap_used)+' of '+hb(m.swap_total)+(m.commit_limit?', commit '+hb(m.commit_total)+' of '+hb(m.commit_limit):'')+')';
 const ad=$('advice');ad.replaceChildren();
 m.advice.forEach(a=>{const p=document.createElement('div');p.textContent=(a.kind==='bad'?'! ':a.kind==='warn'?'* ':'- ')+a.text;p.className=a.kind==='info'?'':a.kind;ad.appendChild(p)});
 drawChart($('s2'),$('t2'),m.history.map(h=>[h.ts,h.percent]),true,v=>v.toFixed(0)+'% RAM');
 const liveNames=new Set(m.groups.filter(g=>g.can_close).map(g=>g.name));
 Array.from(picked).forEach(n=>{if(!liveNames.has(n))picked.delete(n)});
 syncTable($('mapps'),m.groups,g=>g.name.toLowerCase(),(tr,g)=>{
  ensureCells(tr,7);
  const c0=tr.children[0];
  let cb=c0.querySelector('input');
  if(CHANGES&&g.can_close){
   if(!cb){cb=document.createElement('input');cb.type='checkbox';c0.appendChild(cb)}
   cb.ariaLabel='Select '+g.name;
   cb.checked=picked.has(g.name);
   cb.onchange=()=>{cb.checked?picked.add(g.name):picked.delete(g.name);updateMemorySelection()};
  }else if(cb){cb.remove()}
  setCell(tr.children[1],g.name+(g.system?' (system)':''));
  setCell(tr.children[2],g.count,'num');
  setCell(tr.children[3],hb(g.rss),'num');
  setCell(tr.children[4],g.share+'%','num');
  setCell(tr.children[5],g.per_hour==null?'-':sgn(g.per_hour),'num'+(g.per_hour>52428800?' up':''));
  const alert=g.leak?'Possible leak':g.spike?'Recent jump':'';setCell(tr.children[6],alert,alert?'tag bad':'');
  labelCells(tr,['Select','App','Processes','RAM','Share','Trend / h','Status']);
 });
 $('mfree').hidden=!CHANGES;
 updateMemorySelection();
 const ro=$('mroles');ro.replaceChildren();
 m.groups.filter(g=>g.roles).slice(0,3).forEach(g=>{const p=document.createElement('div');
  p.textContent=g.name+': '+g.roles.map(r=>r.role+' x'+r.count+' ('+hb(r.rss)+')').join(', ');ro.appendChild(p)});
 const ss=m.session;$('msess').textContent=ss&&ss.age_s>=600?'Since '+ago(ss.since)+' (first sample after boot): memory no process owns '+sgn(ss.unowned_delta)+(ss.nonpaged_delta?', kernel non-paged pool '+sgn(ss.nonpaged_delta):''):'';
 syncTable($('mstart'),m.startup,s=>s.key||s.name,(tr,s)=>{
 ensureCells(tr,3);
  setCell(tr.children[0],s.name+(s.count>1?' ('+s.count+' procs)':''));setCell(tr.children[1],s.source);setCell(tr.children[2],hb(s.rss),'num');
  labelCells(tr,['Startup app','Source','RAM']);
 });
 syncTable($('mprocs'),m.procs,p=>p.pid,(tr,p)=>{
  ensureCells(tr,4);
  setCell(tr.children[0],p.pid,'num');setCell(tr.children[1],p.name);setCell(tr.children[2],hb(p.rss),'num');setCell(tr.children[3],p.services.join(', '),'muted');
  labelCells(tr,['PID','Name','RAM','Hosts']);
 });
}
function updateMemorySelection(){const n=picked.size;$('mselected').textContent=n+' selected';$('mprev').disabled=!n;$('mkill').disabled=!n}
async function freeCall(execute,btn){
 if(!picked.size){toast('Tick the apps to close first');return null}
 const oldTxt=btn?btn.textContent:'';if(btn){btn.disabled=true;btn.textContent=execute?'Closing...':'Checking...'}
 try{
  const r=await fetch('/api/mem/free',{method:'POST',headers:{'Content-Type':'application/json','X-Yuma-Token':TOKEN},body:JSON.stringify({names:[...picked],execute})});
  const d=await r.json();if(!r.ok){toast(d.error||'failed',true);return null}return d
 }catch(e){toast('Request failed: '+e.message,true);return null}
 finally{if(btn){btn.disabled=false;btn.textContent=oldTxt}}
}
function toast(msg,error=false){$('mnote').setAttribute('role',error?'alert':'status');$('mnote').textContent=msg}
function summary(d){return d.targets?d.targets.map(t=>t.name+': '+t.count+' process(es), '+hb(t.rss)).join('; '):d.closed.map(t=>t.name+': closed '+t.closed+' of '+t.count).join('; ')}
function renderClosePlan(d){const box=$('mpreview');box.replaceChildren();box.appendChild(document.createTextNode('Preview — frees about '+hb(d.rss)+': '));
 d.targets.forEach(t=>{const p=document.createElement('div');p.textContent='✓ '+t.name+': '+t.count+' process(es), '+hb(t.rss);box.appendChild(p)});
 d.refused.forEach(t=>{const p=document.createElement('div');p.className='bad';p.textContent='⚠ '+t.name+': '+t.reason;box.appendChild(p)});box.hidden=false}
$('mprev').onclick=async()=>{const d=await freeCall(false,$('mprev'));if(d){renderClosePlan(d);toast(d.targets.length?'Preview ready below.':'Nothing can be closed.')}};
$('mkill').onclick=async()=>{
 const d=await freeCall(false,$('mkill'));
 if(!d||!d.targets.length){if(d)toast('Nothing to close');return}
 $('mconfirm-msg').textContent='Close '+summary(d)+' ('+hb(d.rss)+')? Unsaved work in these apps is lost.';
 $('mconfirm').hidden=false;$('mconfirm-go').focus();
};
function closeMemoryConfirm(){$('mconfirm').hidden=true;$('mkill').focus()}
$('mconfirm-no').onclick=closeMemoryConfirm;
$('mconfirm-go').onclick=async()=>{
 const e=await freeCall(true,$('mconfirm-go'));
 closeMemoryConfirm();
 if(e){picked.clear();updateMemorySelection();$('mpreview').hidden=true;if(lastData&&lastData.memory)renderMem(lastData.memory);toast('Closed '+summary(e))}
};
$('pause-btn').onclick=()=>{
 streamPaused=!streamPaused;
 $('pause-btn').textContent=streamPaused?'Resume live':'Freeze display';
 if(!streamPaused&&lastData)render(lastData);
};
async function loadControlPlane(){
 try{
  const [dr,qr,pr]=await Promise.all([fetch('/api/doctor'),fetch('/api/quarantine'),fetch('/api/policy')]);
  const [doc,q,pol]=await Promise.all([dr.json(),qr.json(),pr.json()]);
  $('ctrl-watch').textContent='Watch: '+(pol.paused?'PAUSED':'active')+' · '+pol.rules.length+' rule(s) · quarantine '+hb(q.bytes||0)+' ('+(q.runs||[]).length+' runs)';
  if(CHANGES){
   const pb=$('ctrl-pause-btn');pb.hidden=false;pb.textContent=pol.paused?'Resume watch':'Pause watch';pb.dataset.paused=pol.paused?'1':'0';
   $('ctrl-purge-btn').hidden=!(q.runs&&q.runs.length);
  }
  const issues=(doc.checks||[]).filter(c=>c.status!=='ok');
  $('ctrl-diag').textContent=issues.length?'Doctor notices: '+issues.map(c=>c.name+' ('+c.status+'): '+c.detail).join(' · '):'Doctor: all '+(doc.checks||[]).length+' checks ok.';
 }catch(e){$('ctrl-diag').textContent='Diagnostics unavailable: '+e.message}
}
$('ctrl-refresh').onclick=loadControlPlane;
$('ctrl-pause-btn').onclick=async()=>{
 const wantResume=$('ctrl-pause-btn').dataset.paused==='1';
 const r=await fetch('/api/control/'+(wantResume?'resume':'pause'),{method:'POST',headers:{'Content-Type':'application/json','X-Yuma-Token':TOKEN},body:JSON.stringify({})});
 const d=await r.json();$('ctrl-msg').textContent=r.ok?(d.paused?'Watch paused.':'Watch resumed.'):(d.error||'failed');
 loadControlPlane();
};
$('ctrl-purge-btn').onclick=async()=>{
 const r=await fetch('/api/control/quarantine/purge',{method:'POST',headers:{'Content-Type':'application/json','X-Yuma-Token':TOKEN},body:JSON.stringify({keep_days:0})});
 const d=await r.json();$('ctrl-msg').textContent=r.ok?('Purged '+d.runs+' run(s), freed '+hb(d.bytes_freed||0)):(d.error||'failed');
 loadControlPlane();
};
loadControlPlane();
setInterval(()=>{
 if(!lastRecvAt)return;
 const age=Math.round((Date.now()-lastRecvAt)/1000);
 $('fresh').textContent=streamPaused?' (paused)':' \u00b7 updated '+age+'s ago';
 if(isLive)$('dot').className='dot '+(age>expectedInterval*2.5?'stale':'live');
},1000);
function connect(){if(es)es.close();es=new EventSource('/stream');
 es.onopen=()=>{isLive=true;$('dot').className='dot live';$('conn').textContent='Live';$('retry').hidden=true};
 es.onmessage=m=>{lastRecvAt=Date.now();const d=JSON.parse(m.data);lastData=d;if(!streamPaused)render(d)};
 es.addEventListener('same',()=>{lastRecvAt=Date.now()});
 es.onerror=()=>{isLive=false;$('dot').className='dot';$('conn').textContent='Disconnected';$('retry').hidden=false}}
$('retry').onclick=connect;
document.addEventListener('visibilitychange',()=>{if(document.hidden){if(es)es.close();isLive=false}else connect()});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('mconfirm').hidden)closeMemoryConfirm()});
document.querySelectorAll('.card.jump').forEach(c=>{const go=()=>$(c.dataset.target).scrollIntoView({behavior:'smooth',block:'start'});c.onclick=go;c.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go()}}});
const savedTheme=localStorage.getItem('yuma-theme')||'system';$('theme').value=savedTheme;
function setTheme(v){if(v==='system')document.documentElement.removeAttribute('data-theme');else document.documentElement.dataset.theme=v;localStorage.setItem('yuma-theme',v)}
$('theme').onchange=e=>setTheme(e.target.value);setTheme(savedTheme);
window.addEventListener('beforeunload',()=>{if(es)es.close()});
connect();
</script></body></html>
"""
