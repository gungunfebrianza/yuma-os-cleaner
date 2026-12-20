"""Real boot timing for startup apps, and a before/after verdict for every change.

Two sources feed one table (`boots`):
  * Windows' own boot diagnostics (event 100). Exact, but many machines never log it.
  * yuma's logon probe: starts shortly after sign-in, waits for CPU and disk to go quiet and records how long
    that took, plus what each startup program consumed meanwhile. Works everywhere, needs yuma to be running
    early (`yuma startup probe install` adds a per-user logon task for that).

`effects()` then lines the startup change log up against those boots: median boot time over the boots before a
batch of changes against the boots after it, with a noise margin so a lucky or unlucky boot is not oversold.
"""
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

from yuma.store import Store
from yuma.startup import StartupItem, WinBackend, _json_list, scan

SETTLE_CPU = 20.0         # total CPU % below this counts as quiet
SETTLE_DISK_MBPS = 5.0    # disk traffic below this counts as quiet
SETTLE_HOLD_S = 15.0      # quiet for this long means the boot has settled
SETTLE_CAP_S = 300.0      # stop waiting after this long past the desktop appearing
LATE_START_S = 120.0      # a probe that starts later than this misses the busy part and records nothing
BATCH_GAP_S = 1800.0      # changes closer together than this are one experiment
MIN_BOOTS = 2             # boots needed on each side before a verdict
WINDOW_BOOTS = 5          # boots compared on each side
DISK_MBPS_ASSUMED = 100.0  # turns bytes read/written into seconds of disk time for the per-app cost
TASK_PATH, TASK_NAME = "\\yuma\\", "yuma boot probe"
CHANGE_ACTIONS = ("enable", "disable", "undo-enable", "undo-disable")

_BOOTS_PS = r"""
$ErrorActionPreference = 'Stop'
$rows = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100} -MaxEvents 60 | ForEach-Object {
  $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{Ts=([datetimeoffset]$_.TimeCreated).ToUnixTimeMilliseconds()/1000; Boot=[int64]$d['BootTime'];
    Main=[int64]$d['MainPathBootTime']; Post=[int64]$d['BootPostBootTime']; Apps=[int]$d['BootNumStartupApps']}
}
@($rows) | ConvertTo-Json -Compress
"""

_last_ingest = 0.0
_ingest_lock = threading.Lock()


# ---------------------------------------------------------------------------------------------
# Windows boot diagnostics
# ---------------------------------------------------------------------------------------------
def windows_boots(b) -> list[dict]:
    """[{ts, boot_ms, main_ms, post_ms, apps}] from event 100, newest first. Empty when not logged."""
    try:
        rows = _json_list(b.powershell(_BOOTS_PS, timeout=60))
    except (RuntimeError, ValueError, subprocess.SubprocessError, OSError):
        return []
    out = []
    for r in rows:
        try:
            out.append({"ts": float(r["Ts"]), "boot_ms": int(r.get("Boot") or 0), "main_ms": int(r.get("Main") or 0),
                        "post_ms": int(r.get("Post") or 0), "apps": int(r.get("Apps") or 0)})
        except (KeyError, TypeError, ValueError):
            continue
    return out


def ingest_windows(store, b, *, force: bool = False, now: float | None = None) -> int:
    """Copy new event-100 boots into the table. At most once an hour across processes unless forced.
    Returns boots written."""
    global _last_ingest
    now = now if now is not None else time.time()
    with _ingest_lock:
        persisted = 0.0
        if hasattr(store, "meta_get"):
            try:
                persisted = float(store.meta_get("bootperf_last_ingest_ts") or 0.0)
            except ValueError:
                persisted = 0.0
        last = max(_last_ingest, persisted)
        if not force and last > 0 and now - last < 3600:
            return 0
        _last_ingest = now
    n = 0
    for e in windows_boots(b):
        if e["boot_ms"] <= 0:
            continue
        store.boot_upsert(e["ts"] - e["boot_ms"] / 1000, boot_ms=e["boot_ms"], main_ms=e["main_ms"] or None,
                          post_ms=e["post_ms"] or None, win_apps=e["apps"] or None)
        n += 1
    if hasattr(store, "meta_set"):
        try:
            store.meta_set("bootperf_last_ingest_ts", str(now))
        except Exception:  # noqa: BLE001
            pass
    return n


# ---------------------------------------------------------------------------------------------
# the logon probe
# ---------------------------------------------------------------------------------------------
def desktop_start(boot_ts: float) -> float | None:
    """When the desktop shell started (earliest explorer.exe since boot), None if it cannot be told."""
    import psutil
    times = []
    for p in psutil.process_iter(["name", "create_time"]):
        try:
            if (p.info["name"] or "").lower() == "explorer.exe" and p.info["create_time"] >= boot_ts - 5:
                times.append(p.info["create_time"])
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return min(times) if times else None


def proc_table() -> dict[str, dict]:
    """{lowercase exe path: {cpu_s, io_mb, rss_mb, created}} summed over running processes."""
    import psutil
    out: dict[str, dict] = {}
    for p in psutil.process_iter(["exe", "cpu_times", "io_counters", "memory_info", "create_time"]):
        try:
            exe = (p.info["exe"] or "").lower()
            if not exe:
                continue
            s = out.setdefault(exe, {"cpu_s": 0.0, "io_mb": 0.0, "rss_mb": 0.0, "created": p.info["create_time"]})
            ct, io, mem = p.info["cpu_times"], p.info["io_counters"], p.info["memory_info"]
            s["cpu_s"] += (ct.user + ct.system) if ct else 0.0
            s["io_mb"] += ((io.read_bytes + io.write_bytes) / 1048576) if io else 0.0
            s["rss_mb"] += (mem.rss / 1048576) if mem else 0.0
            s["created"] = min(s["created"], p.info["create_time"])
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return out


def measure_settle(clock, cpu, disk, sleep, start_at: float, *, hold: float = SETTLE_HOLD_S,
                   cap: float = SETTLE_CAP_S, poll: float = 1.0) -> tuple[float, bool]:
    """(seconds after `start_at` until the machine went quiet and stayed quiet for `hold`, settled?).
    cpu() is a percent, disk() is MB/s since its last call; both are injected so this is testable."""
    quiet_since = None
    while True:
        sleep(poll)
        now = clock()
        busy = cpu() >= SETTLE_CPU or disk() >= SETTLE_DISK_MBPS
        if busy:
            quiet_since = None
        elif quiet_since is None:
            quiet_since = now
        if quiet_since is not None and now - quiet_since >= hold:
            return max(0.0, quiet_since - start_at), True
        if now - start_at >= cap:
            return cap, False


def _live_meters():
    import psutil
    psutil.cpu_percent(interval=None)
    last = {"t": time.time(), "b": _disk_bytes()}

    def disk() -> float:
        now, b = time.time(), _disk_bytes()
        mbps = (b - last["b"]) / 1048576 / max(now - last["t"], 0.001)
        last["t"], last["b"] = now, b
        return mbps
    return (lambda: psutil.cpu_percent(interval=None)), disk


def _disk_bytes() -> int:
    import psutil
    d = psutil.disk_io_counters()
    return (d.read_bytes + d.write_bytes) if d else 0


def collect_obs(items: list[StartupItem], procs: dict[str, dict], desktop_at: float) -> list[dict]:
    """What each enabled startup program had consumed by the time the machine settled."""
    out = []
    for it in items:
        p = procs.get(it.target.lower()) if it.enabled and it.can_toggle and it.target else None
        if p:
            out.append({"label": it.target.lower(), "source": "measured", "cpu_s": round(p["cpu_s"], 2),
                        "io_mb": round(p["io_mb"], 1), "rss_mb": round(p["rss_mb"], 1),
                        "offset_s": round(p["created"] - desktop_at, 1)})
    return out


def _config_fields(items: list[StartupItem]) -> dict:
    on = [i for i in items if i.enabled and i.can_toggle]
    return {"enabled": len(on), "est_ms": sum(i.impact_ms for i in on), "enabled_keys": sorted(i.key for i in on)}


def record_boot(store, items: list[StartupItem], *, boot_time: float | None = None) -> int:
    """Make sure the current boot has a row, with the startup configuration as first seen."""
    import psutil
    bt = boot_time if boot_time is not None else psutil.boot_time()
    return store.boot_upsert(bt, **_config_fields(items))


def _effective_boot_key(boot_time: float, desktop_at: float | None) -> float:
    """Under Windows Fast Startup, psutil.boot_time() stays frozen at the last cold boot across
    multiple shutdown/sign-in cycles. When desktop_at is far newer than boot_time (> 10 min),
    key the boot on desktop_at so every Fast Startup sign-in gets its own boot row."""
    if desktop_at is not None and desktop_at - boot_time > 600:
        return desktop_at
    return boot_time


def probe(store, b=None, *, items: list[StartupItem] | None = None, boot_time: float | None = None,
          desktop_at: float | None = None, clock=time.time, sleep=time.sleep, cpu=None, disk=None,
          procs_fn=proc_table) -> dict:
    """Time this boot's settling and record what the startup programs cost. Run it right after sign-in."""
    import psutil
    b = b or WinBackend()
    raw_bt = boot_time if boot_time is not None else psutil.boot_time()
    desk = desktop_at if desktop_at is not None else desktop_start(raw_bt)
    bt = _effective_boot_key(raw_bt, desk)
    items = items if items is not None else scan(b, deep=False)
    key = record_boot(store, items, boot_time=bt)
    have = next((r for r in store.boots(10) if r["boot_start"] == key), None)
    if have and have["settle_s"] is not None:
        return {"status": "already", "settle_s": have["settle_s"]}
    if desk is None:
        return {"status": "no-desktop"}
    late = clock() - desk
    store.boot_upsert(bt, desktop_s=round(max(0.0, desk - bt), 1))
    if late > LATE_START_S:
        return {"status": "late", "late_s": round(late)}
    if cpu is None or disk is None:
        cpu, disk = _live_meters()
    settle, ok = measure_settle(clock, cpu, disk, sleep, desk)
    obs = collect_obs(items, procs_fn(), desk)
    store.boot_upsert(bt, settle_s=round(settle, 1), settled=int(ok))
    store.obs_add(key, obs)
    return {"status": "settled" if ok else "timeout", "settle_s": round(settle, 1), "observed": len(obs)}


def probe_in_background(store_factory=Store) -> threading.Thread:
    """For long-running commands (watch, serve): time this boot if we started early enough, else do nothing."""
    def work():
        try:
            store = store_factory()
            try:
                probe(store)
            finally:
                store.close()
        except Exception:  # noqa: BLE001 - timing is a bonus, never break the host command
            pass
    t = threading.Thread(target=work, daemon=True, name="yuma-boot-probe")
    t.start()
    return t


# ---- scheduled task that runs the probe at every sign-in ----
def _probe_command() -> tuple[str, str, str]:
    exe = Path(sys.executable)
    quiet = exe.with_name("pythonw.exe")
    return str(quiet if quiet.exists() else exe), "-m yuma startup probe run --quiet", str(Path(__file__).resolve().parent.parent)


_INSTALL_PS = r"""
$ErrorActionPreference = 'Stop'
$a = New-ScheduledTaskAction -Execute $env:YUMA_EXE -Argument $env:YUMA_ARGS -WorkingDirectory $env:YUMA_CWD
$t = New-ScheduledTaskTrigger -AtLogOn -User $env:YUMA_USER
$t.Delay = 'PT20S'
$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskPath $env:YUMA_TP -TaskName $env:YUMA_TN -Action $a -Trigger $t -Settings $s -Description 'Times how long this PC takes to settle after sign-in (yuma).' -Force | Out-Null
"""
_REMOVE_PS = "$ErrorActionPreference='Stop'; Unregister-ScheduledTask -TaskPath $env:YUMA_TP -TaskName $env:YUMA_TN -Confirm:$false"
_STATUS_PS = ("$ErrorActionPreference='SilentlyContinue'; @(Get-ScheduledTask -TaskPath $env:YUMA_TP -TaskName $env:YUMA_TN "
              "| Select-Object @{n='Name';e={$_.TaskName}},@{n='State';e={[string]$_.State}}) | ConvertTo-Json -Compress")


def probe_task(b, action: str) -> str:
    """install | remove | status. Per-user task, no elevation needed. Returns a message, raises on failure."""
    env = {"YUMA_TP": TASK_PATH, "YUMA_TN": TASK_NAME}
    if action == "status":
        rows = [r for r in _json_list(b.powershell(_STATUS_PS, env=env, timeout=30)) if r.get("Name") == TASK_NAME]
        return f"installed ({rows[0].get('State', '?')})" if rows else "not installed"
    if action == "remove":
        b.powershell(_REMOVE_PS, env=env, timeout=30)
        return "removed"
    if action == "install":
        exe, args, cwd = _probe_command()
        b.powershell(_INSTALL_PS, env={**env, "YUMA_EXE": exe, "YUMA_ARGS": args, "YUMA_CWD": cwd,
                                       "YUMA_USER": b.current_user()}, timeout=60)
        return "installed: runs 20 seconds after every sign-in"
    raise ValueError("action must be install, remove or status")


# ---------------------------------------------------------------------------------------------
# reading the data back
# ---------------------------------------------------------------------------------------------
def metric_of(row: dict) -> tuple[float, str] | None:
    """The number used to compare boots: post-logon settle time. Windows' figure when it has one."""
    if row.get("post_ms"):
        return row["post_ms"] / 1000, "windows"
    if row.get("settle_s") is not None:
        return float(row["settle_s"]), "probe"
    return None


def _series(rows: list[dict]) -> tuple[list[tuple[int, float]], str]:
    """(oldest-first [(boot_start, seconds)], source) using whichever source covers more boots.
    Excludes timed-out probes (settled == 0) so 300s timeouts don't poison medians/noise."""
    by: dict[str, list[tuple[int, float]]] = {"windows": [], "probe": []}
    for r in sorted(rows, key=lambda r: r["boot_start"]):
        m = metric_of(r)
        if not m:
            continue
        if m[1] == "probe" and r.get("settled") == 0:
            continue
        by[m[1]].append((r["boot_start"], m[0]))
    src = "windows" if len(by["windows"]) >= len(by["probe"]) and by["windows"] else "probe"
    return by[src], src


def _robust_spread(vals: list[float]) -> float:
    """Robust half-spread using MAD (1.4826 * median(|x - med|)), resistant to single Windows Update
    outlier boots; falls back to half-range only for tiny 2-3 sample sets when MAD is 0."""
    if len(vals) < 2:
        return 0.0
    med = statistics.median(vals)
    mad = statistics.median(abs(v - med) for v in vals)
    if mad > 0:
        return 1.4826 * mad
    return (max(vals) - min(vals)) / 2


def diff_boots(rows: list[dict]) -> dict | None:
    """Compare the latest measured boot against the fastest recent baseline boot, listing which
    startup items were added or removed between them."""
    measured = []
    for r in rows:
        m = metric_of(r)
        if m and not (m[1] == "probe" and r.get("settled") == 0):
            measured.append((r, m[0], m[1]))
    if len(measured) < 2:
        return None
    latest_row, latest_s, src = measured[0]
    same_src = [(r, s) for r, s, ms in measured[1:15] if ms == src]
    if not same_src:
        return None
    fast_row, fast_s = min(same_src, key=lambda rs: rs[1])
    cur_keys = set(latest_row.get("enabled_keys") or [])
    prev_keys = set(fast_row.get("enabled_keys") or [])
    return {
        "latest_boot": latest_row["boot_start"],
        "latest_s": round(latest_s, 1),
        "fastest_boot": fast_row["boot_start"],
        "fastest_s": round(fast_s, 1),
        "delta_s": round(latest_s - fast_s, 1),
        "source": src,
        "added": sorted(cur_keys - prev_keys) if (cur_keys or prev_keys) else [],
        "removed": sorted(prev_keys - cur_keys) if (cur_keys or prev_keys) else [],
    }


def _stats(vals: list[float]) -> dict:
    return {"n": len(vals), "median": round(statistics.median(vals), 1) if vals else None,
            "min": round(min(vals), 1) if vals else None, "max": round(max(vals), 1) if vals else None}


def _net_changes(entries: list[dict]) -> list[dict]:
    """One line per entry whose final state differs from where the batch started."""
    first: dict[str, dict] = {}
    last: dict[str, dict] = {}
    for e in entries:
        first.setdefault(e["key"], e)
        last[e["key"]] = e
    out = []
    for k, f in first.items():
        was, now = bool((f["before"] or {}).get("enabled")), bool((last[k]["after"] or {}).get("enabled"))
        if was != now:
            out.append({"key": k, "name": f["name"], "now": "on" if now else "off"})
    return out


def effects(store, *, items: list[StartupItem] | None = None, k: int = WINDOW_BOOTS, min_boots: int = MIN_BOOTS,
            gap_s: float = BATCH_GAP_S) -> list[dict]:
    """Newest first: one verdict per batch of startup changes, from the boots either side of it."""
    series, metric = _series(store.boots(500))
    log = [e for e in reversed(store.startup_log(2000))
           if e["ok"] and not e["dry_run"] and (e.get("detail") or "") != "pending" and e["action"] in CHANGE_ACTIONS]
    raw_batches: list[list[dict]] = []
    for e in log:
        if raw_batches and e["ts"] - raw_batches[-1][-1]["ts"] <= gap_s:
            raw_batches[-1].append(e)
        else:
            raw_batches.append([e])
    # Filter out net-noop batches BEFORE computing neighbor boundaries so they don't truncate windows.
    batches: list[tuple[list[dict], list[dict]]] = []
    for b in raw_batches:
        ch = _net_changes(b)
        if ch:
            batches.append((b, ch))
    by_key = {i.key: i for i in items or []}
    out = []
    for n, (batch, changes) in enumerate(batches):
        t0, t1 = batch[0]["ts"], batch[-1]["ts"]
        prev_end = batches[n - 1][0][-1]["ts"] if n else 0.0
        next_start = batches[n + 1][0][0]["ts"] if n + 1 < len(batches) else float("inf")
        before = [v for bs, v in series if prev_end < bs < t0][-k:]
        after = [v for bs, v in series if t1 < bs < next_start][:k]
        eff = {"ts": t0, "changes": changes, "metric": metric, "before": _stats(before), "after": _stats(after),
               "delta_s": None, "noise_s": None, "verdict": "waiting", "need": 0, "estimated_s": None}
        if by_key and all(c["key"] in by_key for c in changes):
            eff["estimated_s"] = round(sum((1 if c["now"] == "off" else -1) * by_key[c["key"]].impact_ms
                                           for c in changes) / 1000, 1)
        if not series:
            eff["verdict"] = "no-data"
        elif len(before) < min_boots or len(after) < min_boots:
            eff["need"] = max(0, min_boots - len(after))
            eff["verdict"] = "waiting" if len(before) >= min_boots else "no-baseline"
        else:
            delta = statistics.median(after) - statistics.median(before)
            noise = max(2.0, _robust_spread(before), _robust_spread(after))
            eff.update(delta_s=round(delta, 1), noise_s=round(noise, 1),
                       verdict="faster" if delta < -noise else "slower" if delta > noise else "unclear")
        out.append(eff)
    return out[::-1]


def describe(eff: dict) -> str:
    names = ", ".join(f"{c['name']} {c['now']}" for c in eff["changes"][:4])
    if len(eff["changes"]) > 4:
        names += f" +{len(eff['changes']) - 4} more"
    v, b, a = eff["verdict"], eff["before"], eff["after"]
    if v == "faster":
        res = f"{b['median']:g}s -> {a['median']:g}s ({eff['delta_s']:+g}s, {a['n']} boots after vs {b['n']} before)"
    elif v == "slower":
        res = f"slower: {b['median']:g}s -> {a['median']:g}s ({eff['delta_s']:+g}s)"
    elif v == "unclear":
        res = f"no clear change ({eff['delta_s']:+g}s is within the normal ±{eff['noise_s']:g}s variation)"
    elif v == "waiting":
        res = f"waiting for boots after the change ({a['n']} so far, need {MIN_BOOTS})"
    elif v == "no-baseline":
        res = "no boots recorded before this change, so nothing to compare with"
    else:
        res = "no boot timings recorded yet"
    return f"{names}: {res}"


def summary(store, *, items: list[StartupItem] | None = None, limit: int = 15) -> dict:
    """Everything the dashboard shows about boot timing."""
    rows = store.boots(500)
    series, metric = _series(rows)
    vals = [v for _, v in series]
    recent, older = vals[-WINDOW_BOOTS:], vals[-2 * WINDOW_BOOTS:-WINDOW_BOOTS]
    boots = []
    for r in rows[:limit]:
        m = metric_of(r)
        boots.append({"boot_start": r["boot_start"], "value_s": round(m[0], 1) if m else None,
                      "source": m[1] if m else None, "total_s": round(r["boot_ms"] / 1000, 1) if r["boot_ms"] else None,
                      "desktop_s": r["desktop_s"], "enabled": r["enabled"], "settled": r["settled"]})
    return {"metric": metric if vals else None, "boots": boots, "count": len(vals),
            "recent": _stats(recent), "older": _stats(older),
            "effects": [{**e, "text": describe(e)} for e in effects(store, items=items)][:10]}


def measured_by_target(store) -> dict[str, dict]:
    """{lowercase exe path: {cpu_s, io_mb, boots}} as the median over recent probed boots."""
    out = {}
    for (source, label), rows in store.obs_recent(WINDOW_BOOTS).items():
        if source == "measured":
            out[label] = {"cpu_s": statistics.median(r["cpu_s"] or 0.0 for r in rows),
                          "io_mb": statistics.median(r["io_mb"] or 0.0 for r in rows), "boots": len(rows)}
    return out
