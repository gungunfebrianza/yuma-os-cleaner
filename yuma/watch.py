"""The proactive loop: observe, detect, alert, and (only where policy allows) act.

One `tick` does, in order: snapshot, alerts, orphan processes, policy clean. Actions that modify
anything (kill, quarantine, delete) are skipped when the PAUSE file exists or dry_run is set.
Quarantine/delete rules only run while the user is idle, in an emergency (low disk), at logon,
or when forced; otherwise they degrade to suggestions.
"""
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Callable

from yuma.actions import ActionReport, apply_policy
from yuma.audit import AuditLogger
from yuma.cleaner import clean_target
from yuma.detect import BASELINE_SNAPSHOTS, Alert, detect
from yuma.devcache import SIZE_TTL_S, DevCache, clear_many, survey
from yuma.forecast import clean_worth_it
from yuma.health import Health, compute_health
from yuma.hibernate import HiberStatus
from yuma.live import processes
from yuma.notify import toast_many
from yuma.owners import shared_index
from yuma.paths import temp_roots
from yuma.platforms import io_threads
from yuma.policy import Policy, is_paused
from yuma.procs import Orphan, find_orphans, group_cpu, groups_cpu, held_entries, kill_group, list_procs

_ORIG_GROUP_CPU = group_cpu
from yuma.quarantine import Quarantine, purge
from yuma.runlog import record_clean
from yuma.sandbox import sweep_stale
from yuma.scratch import find_sessions, mark_live, remove_emptied, scratch_root, split, target_for
from yuma.snapshot import Snapshot, take_snapshot
from yuma.store import Store

_DND_BUILD_PROCS = frozenset({
    "cargo", "cargo.exe", "rustc", "rustc.exe", "cc1", "cc1plus", "gcc", "g++", "clang", "clang++",
    "cl.exe", "link.exe", "msbuild.exe", "ninja", "ninja.exe", "make", "cmake", "pytest",
    "npm", "pnpm", "yarn", "pip", "uv", "docker", "podman", "mvn", "gradle",
})


def _tick_delta_ms(now_tick: int, last_tick: int) -> int:
    """Unsigned 32-bit modular difference between GetTickCount() and LASTINPUTINFO.dwTime.
    Safe past 24.85 days (signed int32 overflow) and 49.7 days (uint32 wraparound)."""
    return ((now_tick & 0xFFFFFFFF) - (last_tick & 0xFFFFFFFF)) & 0xFFFFFFFF


def idle_seconds() -> float:
    """Seconds since the last keyboard/mouse input. 0 when it cannot be read."""
    if sys.platform == "darwin":
        return mac_idle_seconds()
    if sys.platform.startswith("linux"):
        return linux_idle_seconds()
    if sys.platform != "win32":
        return 0.0
    from yuma._win32 import last_input_ticks

    ticks = last_input_ticks()
    if ticks is None:
        return 0.0
    return _tick_delta_ms(ticks[0], ticks[1]) / 1000.0


def parse_hid_idle(text: str) -> float | None:
    """HIDIdleTime (nanoseconds) from `ioreg -c IOHIDSystem` output, in seconds."""
    m = re.search(r'"HIDIdleTime"\s*=\s*(\d+)', text)
    return int(m.group(1)) / 1e9 if m else None


def mac_idle_seconds() -> float:
    try:
        r = subprocess.run(["ioreg", "-c", "IOHIDSystem", "-d", "4"], capture_output=True, text=True,
                           errors="replace", timeout=10, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return 0.0
    return parse_hid_idle(r.stdout) or 0.0


def parse_gdbus_uint(text: str) -> int | None:
    """`(uint64 672586,)` from gdbus call output."""
    m = re.search(r"uint\d+\s+(\d+)", text)
    return int(m.group(1)) if m else None


def _run_quiet(args: list[str], timeout: float = 5) -> str | None:
    try:
        r = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout if r.returncode == 0 else None


_LINUX_IDLE_TOOL: str | None = None  # "gdbus" | "xprintidle" | "none" (cached per process)


def linux_idle_seconds() -> float:
    """GNOME (X11 or Wayland) through Mutter's IdleMonitor, else xprintidle on X11. 0 when there
    is no desktop session to ask (a server, or a timer started before login): never idle, so
    automatic cleaning waits for a manual, logon or emergency trigger."""
    global _LINUX_IDLE_TOOL
    if _LINUX_IDLE_TOOL == "none":
        return 0.0
    if _LINUX_IDLE_TOOL in (None, "gdbus"):
        out = _run_quiet(["gdbus", "call", "--session", "--dest", "org.gnome.Mutter.IdleMonitor",
                          "--object-path", "/org/gnome/Mutter/IdleMonitor/Core",
                          "--method", "org.gnome.Mutter.IdleMonitor.GetIdletime"])
        ms = parse_gdbus_uint(out) if out else None
        if ms is not None:
            _LINUX_IDLE_TOOL = "gdbus"
            return ms / 1000.0
    if _LINUX_IDLE_TOOL in (None, "xprintidle"):
        out = _run_quiet(["xprintidle"])
        try:
            ms = int(out.strip()) if out else None
        except ValueError:
            ms = None
        if ms is not None:
            _LINUX_IDLE_TOOL = "xprintidle"
            return ms / 1000.0
    if _LINUX_IDLE_TOOL is None:
        _LINUX_IDLE_TOOL = "none"
    return 0.0


def _active_build_proc(procs: list) -> str | None:
    """Return the name of an active heavy build/install process for Do-Not-Disturb deferral."""
    for p in procs or ():
        n = (getattr(p, "name", "") or "").lower()
        if n in _DND_BUILD_PROCS:
            return p.name
    return None


@dataclass
class TickReport:
    snapshot: Snapshot
    alerts: list[Alert] = field(default_factory=list)
    orphans: list[Orphan] = field(default_factory=list)
    reaped: list[str] = field(default_factory=list)
    actions: ActionReport | None = None
    trigger: str = "none"
    skipped: list[str] = field(default_factory=list)  # why an action did not run
    health: Health | None = None
    new_startup: list[str] = field(default_factory=list)  # messages for startup entries that just appeared
    extras: list[str] = field(default_factory=list)  # what the scratch and caches steps found or did


def _scratch_step(policy: Policy, store: Store, rep: TickReport, roots: list[str], _caches, *, act_ok: bool,
                  emergency: bool, dry_run: bool, now: float, audit: AuditLogger | None, quarantine_base,
                  say: Callable[[str, str], None], spent: int, sessions: list | None = None,
                  procs: list | None = None, live_procs_fn=None, **_kw) -> int:
    """Idle Claude Code sessions. Same gates as the temp clean (trigger, PAUSE, min gain), the
    per-run cap is shared with it, and the oldest sessions go first."""
    if policy.scratch_mode == "observe":
        return 0
    root = scratch_root(roots)
    if root is None:
        return 0
    hours = policy.scratch_emergency_idle_hours if emergency else policy.scratch_age_days * 24
    if sessions is None:  # the full snapshot of this tick already measured them: reuse, do not walk again
        sessions = find_sessions(root)
    mark_live(sessions, live_procs_fn() if live_procs_fn else processes(procs))
    idle, _active = split(sessions, 0, now, min_idle_hours=hours)
    total = sum(s.bytes for s in idle)
    if not idle or (total < policy.min_gain_mb * 1024**2 and not emergency and rep.trigger != "manual"):
        return 0
    msg = f"Claude Code scratch: {len(idle)} session(s) idle {hours:g}h+, {total // 1024**2} MB"
    mode = policy.scratch_mode
    if mode == "suggest" or not act_ok or dry_run:
        rep.extras.append(f"{msg} [{'suggest' if mode == 'suggest' else 'dry-run' if dry_run else 'waiting'}]")
        if dry_run:
            store.add_event("proposal", f"{mode} {msg}", key="claude-scratch", dry_run=True, ts=now)
        elif mode == "suggest" and not store.recently("suggest", "claude-scratch",
                                                       policy.alert_cooldown_hours * 3600, now):
            store.add_event("suggest", msg, key="claude-scratch", ts=now)
            say("yuma: suggestion", msg + " (run `yuma scratch --execute`)")
        return 0

    cap = int(policy.max_gb_per_run * 1024**3) - spent
    chosen, used = [], 0
    for s in sorted(idle, key=lambda s: s.last_active):
        if used + s.bytes > cap:
            break
        chosen.append(s)
        used += s.bytes
    if not chosen:
        rep.skipped.append(f"scratch: would exceed {policy.max_gb_per_run:g} GB per-run cap")
        return 0
    q = None
    if mode == "quarantine":
        max_q = int(policy.quarantine_max_gb * 1024**3) if policy.quarantine_max_gb > 0 else None
        purge(policy.keep_days, quarantine_base, max_total_bytes=max_q)
        q = Quarantine(quarantine_base)
    with (AuditLogger() if audit is None else _NoClose(audit)) as a_log:
        res = clean_target(target_for(chosen), min_age_days=hours / 24, dry_run=False,
                           audit_logger=a_log, quarantine=q, walk_threads=4)
    removed = remove_emptied(chosen)
    record_clean(store, res, workers=io_threads(8), source="watch", dry_run=False,
                 quarantine_run=q.run_id if q else None, ts=now)
    done = f"{mode} Claude Code scratch: {removed} session(s), {res.deleted} files, {res.bytes_freed // 1024**2} MB"
    store.add_event("action", done, key="claude-scratch", ts=now,
                    data={"sessions": removed, "files": res.deleted, "bytes": res.bytes_freed,
                          "quarantine_run": q.run_id if q else None})
    if q is not None and res.deleted:
        store.record_action("quarantine", done, target=q.run_id, reversible=True,
                            undo_data={"run_id": q.run_id}, bytes_quarantined=res.bytes_freed, ts=now)
    elif res.bytes_freed:
        store.record_action("scratch", done, target="claude-scratch", bytes_freed=res.bytes_freed, ts=now)
    rep.extras.append(done)
    if res.bytes_freed:
        say("yuma: cleaned", done + (f". Undo: yuma restore {q.run_id}" if q else ""))
    return res.bytes_freed


class _NoClose:
    """Context manager wrapper that yields an existing AuditLogger without closing/flushing early."""

    def __init__(self, obj):
        self._obj = obj

    def __enter__(self):
        return self._obj

    def __exit__(self, *_exc):
        return None


def _caches_step(policy: Policy, store: Store, rep: TickReport, _roots, caches: list[DevCache] | None, *,
                 act_ok: bool, user_idle: bool, dry_run: bool, now: float, say: Callable[[str, str], None],
                 audit: AuditLogger | None = None, procs: list | None = None, **_kw) -> None:
    """Package-manager caches. Clearing waits for the user to be idle (or a manual/logon tick), even
    in an emergency, so it never pulls a cache from under a running install."""
    if caches is None or policy.caches_mode == "observe":
        return
    if store.recently("action", "caches", policy.caches_every_days * 86400, now):
        return
    if policy.caches_mode == "suggest" and store.recently("suggest", "caches", policy.alert_cooldown_hours * 3600, now):
        return
    found = [s for s in survey(caches, max_age_s=SIZE_TTL_S) if s.clearable]
    total = sum(s.bytes for s in found)
    if total < policy.caches_gb * 1024**3:
        return
    parts = ", ".join(f"{s.cache.name} {s.bytes / 1024**3:.1f} GB" for s in sorted(found, key=lambda s: -s.bytes))
    msg = f"package caches: {total / 1024**3:.1f} GB ({parts})"
    can_clear = act_ok and (user_idle or rep.trigger in ("manual", "logon"))
    if can_clear and policy.dnd_defer_processes and rep.trigger != "manual":
        busy_build = _active_build_proc(procs)
        if busy_build:
            rep.skipped.append(f"caches: deferred while {busy_build} is running")
            can_clear = False
    if policy.caches_mode == "suggest" or not can_clear or dry_run:
        rep.extras.append(f"{msg} [{'suggest' if policy.caches_mode == 'suggest' else 'dry-run' if dry_run else 'waiting'}]")
        if dry_run:
            store.add_event("proposal", f"clear {msg}", key="caches", dry_run=True, ts=now)
        elif policy.caches_mode == "suggest":
            store.add_event("suggest", msg, key="caches", ts=now)
            say("yuma: suggestion", msg + " (run `yuma caches --execute`)")
        return

    with (AuditLogger() if audit is None else _NoClose(audit)) as a_log:
        freed, failed = 0, []
        for s, r in zip(found, clear_many(found)):
            freed += r.freed
            if r.freed:
                a_log.log_delete(f"cache_{r.name}", s.path, r.freed)
            if not r.ok:
                failed.append(f"{r.name}: {r.detail}")
        a_log.flush()
    done = f"cleared package caches: {freed // 1024**2} MB" + (f"; failed {'; '.join(failed)}" if failed else "")
    store.add_event("action", done, key="caches", ts=now,
                    data={"caches": [s.cache.name for s in found], "bytes": freed, "failed": failed})
    if freed:
        store.record_action("caches", done, target=",".join(s.cache.name for s in found), bytes_freed=freed, ts=now)
    rep.extras.append(done)
    say("yuma: cleaned", done)


def _hibernate_step(policy: Policy, store: Store, rep: TickReport, _roots, _caches, *, emergency: bool,
                    dry_run: bool, now: float, say: Callable[[str, str], None],
                    hiber_fn: Callable[[], HiberStatus] | None = None, **_kw) -> None:
    """hiberfil.sys on a low disk: suggest only. Changing it is a system setting that needs admin, and
    the watch task runs unelevated."""
    if hiber_fn is None or not policy.hibernate_alerts or not emergency:
        return
    if store.recently("suggest", "hibernate", policy.alert_cooldown_hours * 3600, now):
        return
    st = hiber_fn()
    if not st.bytes:
        return
    reduced = st.estimate("reduced")
    msg = f"hiberfil.sys holds {st.bytes / 1024**3:.1f} GB"
    hint = "run `yuma hibernate off`" + (f", or `yuma hibernate reduced` to keep Fast Startup "
                                         f"(~{(st.bytes - reduced) / 1024**3:.1f} GB back)"
                                         if st.file_type == "full" and reduced < st.bytes else "")
    rep.extras.append(f"{msg} [suggest]")
    if not dry_run:
        store.add_event("suggest", f"{msg}; {hint}", key="hibernate", ts=now,
                        data={"bytes": st.bytes, "type": st.file_type})
        say("yuma: low disk", f"{msg}: {hint}")


def _purge_warn_step(policy: Policy, store: Store, rep: TickReport, _roots, _caches, *, dry_run: bool, now: float,
                     say: Callable[[str, str], None], quarantine_base=None, **_kw) -> None:
    """A day before a quarantine run is purged for good, say so once: last call for `yuma restore`."""
    from yuma.quarantine import quarantine_health

    if policy.purge_warn_hours <= 0:
        return
    for r in quarantine_health(policy.keep_days, quarantine_base, now=now)["runs"]:
        hours_left = r["days_left"] * 24
        if not (0 < hours_left <= policy.purge_warn_hours) or r["bytes"] < 10 * 1024**2:
            continue
        if store.recently("purge-warn", r["run"], max(2 * policy.purge_warn_hours, 24) * 3600, now):
            continue
        when = f"{hours_left:.0f} h" if hours_left >= 1 else "under an hour"
        msg = (f"quarantine run {r['run']} ({r['bytes'] / 1024**3:.1f} GB, {r['files']} files) is purged in {when}; "
               f"keep it with `yuma restore {r['run']}`")
        rep.extras.append(msg)
        if not dry_run:
            store.add_event("purge-warn", msg, key=r["run"], ts=now, data={"bytes": r["bytes"], "run": r["run"]})
            say("yuma: quarantine purge soon", msg)


def _budget_step(policy: Policy, store: Store, rep: TickReport, _roots, _caches, *, dry_run: bool, now: float,
                 say: Callable[[str, str], None], **_kw) -> None:
    """Folders with a space budget (`yuma budget add`): alert when one is over, naming what grew."""
    from yuma import budgets

    items = budgets.load()
    if not items:
        return
    for c in budgets.check(items, now=now, record=not dry_run):
        if not c.over:
            continue
        rep.alerts.append(Alert(f"budget:{c.budget.path}", "budget", c.message(), severity="warn"))
        if dry_run or store.recently("alert", f"budget:{c.budget.path}", policy.alert_cooldown_hours * 3600, now):
            continue
        store.add_event("alert", c.message(), key=f"budget:{c.budget.path}", ts=now,
                        data={"kind": "budget", "bytes": c.bytes, "limit": c.budget.limit})
        say("yuma: over budget", c.message())


def battery_saver_reason() -> str | None:
    """Why this tick should stay light: on battery, or macOS Low Power Mode. None when on power."""
    try:
        import psutil

        b = psutil.sensors_battery()
    except (AttributeError, NotImplementedError, OSError, RuntimeError):
        b = None
    if b is not None and b.power_plugged is False:
        return f"on battery ({b.percent:.0f}%)"
    if sys.platform == "darwin":
        out = _run_quiet(["pmset", "-g"])
        if out and re.search(r"\blowpowermode\s+1\b", out):
            return "Low Power Mode"
    return None


def adaptive_due(policy: Policy, store: Store, now: float, roots: list[str]) -> tuple[bool, str]:
    """For scheduled ticks: (run now?, why not). After quiet ticks the gap doubles, up to
    adaptive_max_factor x the interval; anything happening, or a low disk, runs at once."""
    if not policy.adaptive_ticks:
        return True, ""
    try:
        due = float(store.meta_get("watch_next_due") or 0)
    except ValueError:
        due = 0.0
    if now >= due:
        return True, ""
    import shutil

    from yuma.platforms import system_volume

    # the temp drive and the system drive (TEMP may have been moved off C: with `yuma relocate`)
    for where in ([roots[0]] if roots else []) + [system_volume()]:
        try:
            if shutil.disk_usage(where).free < policy.low_disk_gb * 1024**3:
                return True, ""
        except OSError:
            return True, ""
    return False, time.strftime("%H:%M", time.localtime(due))


def plan_next_tick(policy: Policy, store: Store, rep: TickReport, now: float) -> float:
    """Remember when the next scheduled tick should really run. Returns the gap in seconds."""
    base = policy.interval_minutes * 60.0
    busy = bool(rep.alerts or rep.orphans or rep.reaped or (rep.actions and rep.actions.acted)
                or rep.trigger in ("emergency", "manual"))
    if not busy:
        prev = store.snapshots(since=now - 3 * base - 60)
        if len(prev) >= 2:
            a, b = prev[0], prev[-1]
            busy = abs(b.total_entries - a.total_entries) > 20 or abs(b.free_bytes - a.free_bytes) > 1024**3
    try:
        last_gap = float(store.meta_get("watch_gap") or base)
    except ValueError:
        last_gap = base
    gap = base if busy or not policy.adaptive_ticks else min(base * policy.adaptive_max_factor, max(base, last_gap * 2))
    store.meta_set("watch_gap", str(gap))
    store.meta_set("watch_next_due", str(now + gap - min(60.0, base / 4)))  # slack for the scheduler's jitter
    return gap


def _reclaimable(policy: Policy, snap: Snapshot) -> int:
    """Upper bound of what quarantine/delete rules could free, from snapshot bytes.
    Excludes claude:* session families (handled separately by scratch_mode)."""
    total = 0
    for fam in snap.families.values():
        if fam.family.startswith("claude:"):
            continue
        rule = policy.rule_for(fam.sample or fam.family)
        if rule and rule.level() >= 2:
            total += fam.bytes
    return total


WATCH_LOG_MAX = 1024**2  # watch.log (the service's stdout, appended by systemd/launchd) rotates past this


def rotate_log(path, max_bytes: int = WATCH_LOG_MAX) -> bool:
    """Moves path to path.1 (replacing the previous one) once it is larger than max_bytes. Falls
    back to copy-truncate on Windows if another handle still holds the log file open."""
    try:
        if os.path.getsize(path) <= max_bytes:
            return False
        try:
            os.replace(path, f"{path}.1")
            return True
        except PermissionError:
            import shutil
            shutil.copyfile(path, f"{path}.1")
            with open(path, "r+b") as fh:
                fh.truncate(0)
            return True
    except OSError:
        return False


def tick(policy: Policy, store: Store, *, roots: list[str] | None = None, **kw) -> TickReport:
    """One /proc scan serves every clean of the tick (see owners.shared_index)."""
    roots = roots if roots is not None else temp_roots()
    with shared_index(roots):
        return _tick(policy, store, roots=roots, **kw)


def _stale_step(policy: Policy, store: Store, rep: TickReport, roots: list[str], _caches, *, act_ok: bool,
                emergency: bool, dry_run: bool, now: float, audit: AuditLogger | None, quarantine_base,
                say: Callable[[str, str], None], spent: int, live_procs_fn=None, **_kw) -> int:
    """Stale top-level temp folders driven by [stale] in policy.toml. Returns bytes acted on."""
    if policy.stale_mode == "observe":
        return 0
    from yuma import stale as stl
    from yuma.cli import _load_excludes

    folders = stl.find_folders(roots, _load_excludes(None))
    lprocs = live_procs_fn() if live_procs_fn else processes()
    stale_f, _busy = stl.split(folders, policy.stale_idle_hours, lprocs, now=now)
    total = sum(f.bytes for f in stale_f)
    if not stale_f or (total < policy.min_gain_mb * 1024**2 and not emergency and rep.trigger != "manual"):
        return 0
    msg = f"stale temp: {len(stale_f)} folder(s) idle {policy.stale_idle_hours:g}h+, {total // 1024**2} MB"
    mode = policy.stale_mode
    if mode == "suggest" or not act_ok or dry_run:
        rep.extras.append(f"{msg} [{'suggest' if mode == 'suggest' else 'dry-run' if dry_run else 'waiting'}]")
        if dry_run:
            store.add_event("proposal", f"{mode} {msg}", key="stale-temp", dry_run=True, ts=now)
        elif mode == "suggest" and not store.recently("suggest", "stale-temp",
                                                       policy.alert_cooldown_hours * 3600, now):
            store.add_event("suggest", msg, key="stale-temp", ts=now)
            say("yuma: suggestion", msg + " (run `yuma stale --execute`)")
        return 0
    cap = max(0, int(policy.max_gb_per_run * 1024**3) - spent)
    chosen, used = [], 0
    for f in sorted(stale_f, key=lambda x: x.newest):
        if used + f.bytes > cap:
            break
        chosen.append(f)
        used += f.bytes
    if not chosen:
        rep.skipped.append(f"stale: would exceed {policy.max_gb_per_run:g} GB per-run cap")
        return 0
    q = None
    if mode == "quarantine":
        max_q = int(policy.quarantine_max_gb * 1024**3) if policy.quarantine_max_gb > 0 else None
        purge(policy.keep_days, quarantine_base, max_total_bytes=max_q)
        q = Quarantine(quarantine_base)
    with (AuditLogger() if audit is None else _NoClose(audit)) as a_log:
        res = clean_target(stl.target_for(chosen), min_age_days=policy.stale_idle_hours / 24, dry_run=False,
                           audit_logger=a_log, quarantine=q, walk_threads=4)
    removed = stl.remove_emptied(chosen)
    record_clean(store, res, workers=io_threads(8), source="watch", dry_run=False,
                 quarantine_run=q.run_id if q else None, ts=now)
    done = f"{mode} stale temp: {removed} folder(s), {res.deleted} files, {res.bytes_freed // 1024**2} MB"
    store.add_event("action", done, key="stale-temp", ts=now,
                    data={"folders": removed, "files": res.deleted, "bytes": res.bytes_freed,
                          "quarantine_run": q.run_id if q else None})
    if q is not None and res.deleted:
        store.record_action("quarantine", done, target=q.run_id, reversible=True,
                            undo_data={"run_id": q.run_id}, bytes_quarantined=res.bytes_freed, ts=now)
    elif res.bytes_freed:
        store.record_action("stale", done, target="stale-temp", bytes_freed=res.bytes_freed, ts=now)
    rep.extras.append(done)
    if res.bytes_freed:
        say("yuma: cleaned", done + (f". Undo: yuma restore {q.run_id}" if q else ""))
    return res.bytes_freed


def _builds_step(policy: Policy, store: Store, rep: TickReport, roots: list[str], _caches, *, act_ok: bool,
                 emergency: bool, dry_run: bool, now: float, audit: AuditLogger | None, quarantine_base,
                 say: Callable[[str, str], None], spent: int, live_procs_fn=None, **_kw) -> int:
    """Rebuildable build caches driven by [builds] in policy.toml. Returns bytes acted on."""
    if policy.builds_mode == "observe":
        return 0
    from yuma import builds as bld
    from yuma.diskcli import remove_builds

    scan_roots = list(roots) + list(policy.builds_paths)
    found = bld.find_builds(scan_roots) + bld.find_task_outputs(roots)
    lprocs = live_procs_fn() if live_procs_fn else processes()
    ok, _busy = bld.split(found, policy.builds_idle_minutes, lprocs, now=now)
    ok, _spared = bld.filter_builds(ok, max_cost=policy.builds_max_cost)
    total = sum(b.bytes for b in ok)
    if not ok or (total < policy.min_gain_mb * 1024**2 and not emergency and rep.trigger != "manual"):
        return 0
    msg = f"build caches: {len(ok)} item(s) idle {policy.builds_idle_minutes:g}m+, {total // 1024**2} MB"
    mode = policy.builds_mode
    if mode == "suggest" or not act_ok or dry_run:
        rep.extras.append(f"{msg} [{'suggest' if mode == 'suggest' else 'dry-run' if dry_run else 'waiting'}]")
        if dry_run:
            store.add_event("proposal", f"{mode} {msg}", key="builds", dry_run=True, ts=now)
        elif mode == "suggest" and not store.recently("suggest", "builds",
                                                       policy.alert_cooldown_hours * 3600, now):
            store.add_event("suggest", msg, key="builds", ts=now)
            say("yuma: suggestion", msg + " (run `yuma builds --execute`)")
        return 0
    cap = max(0, int(policy.max_gb_per_run * 1024**3) - spent)
    chosen, used = [], 0
    for b in sorted(ok, key=lambda x: x.newest):
        if used + b.bytes > cap:
            break
        chosen.append(b)
        used += b.bytes
    if not chosen:
        rep.skipped.append(f"builds: would exceed {policy.max_gb_per_run:g} GB per-run cap")
        return 0
    q = None
    if mode == "quarantine":
        max_q = int(policy.quarantine_max_gb * 1024**3) if policy.quarantine_max_gb > 0 else None
        purge(policy.keep_days, quarantine_base, max_total_bytes=max_q)
        q = Quarantine(quarantine_base)
    with (AuditLogger() if audit is None else _NoClose(audit)) as a_log:
        freed, _locked = remove_builds(chosen, a_log, policy.builds_idle_minutes, quarantine=q)
    done = f"{mode} build caches: {len(chosen)} item(s), {freed // 1024**2} MB"
    store.add_event("action", done, key="builds", ts=now,
                    data={"items": len(chosen), "bytes": freed, "quarantine_run": q.run_id if q else None})
    if q is not None and freed:
        store.record_action("quarantine", done, target=q.run_id, reversible=True,
                            undo_data={"run_id": q.run_id}, bytes_quarantined=freed, ts=now)
    elif freed:
        store.record_action("builds", done, target="builds", bytes_freed=freed, ts=now)
    rep.extras.append(done)
    if freed:
        say("yuma: cleaned", done + (f". Undo: yuma restore {q.run_id}" if q else ""))
    return freed


def _sample_memory_for_watch(store: Store, now: float, *, record: bool = True) -> dict | None:
    """Lightweight memory sample during watch ticks so `health` includes all 7 pillars and
    `yuma report`'s RAM-by-hour section populates even when `yuma serve` is not running."""
    import psutil
    from yuma.memory import group_procs, sample_processes, sample_system

    try:
        sys_mem = sample_system()
        procs = sample_processes()
    except (OSError, psutil.Error):
        return None
    groups = group_procs(procs)
    commit_pct = (sys_mem.commit_total / sys_mem.commit_limit * 100.0) if sys_mem.commit_limit else None
    if record:
        top_map = {g.name: g.rss for g in groups[:20]}
        store.mem_hourly_add(now, sys_mem.percent, sys_mem.used, commit_pct, top_map)
    return {
        "percent": sys_mem.percent,
        "commit_total": sys_mem.commit_total,
        "commit_limit": sys_mem.commit_limit,
        "commit_pct": commit_pct,
        "leaks": [],
        "spikes": [],
    }


def _tick(policy: Policy, store: Store, *, roots: list[str] | None = None, now: float | None = None,
         dry_run: bool = False, force: bool = False, logon: bool = False,
         notify: Callable[[str, str], object] | None = None, idle_fn: Callable[[], float] = idle_seconds,
         procs_fn=list_procs, audit: AuditLogger | None = None, quarantine_base=None,
         startup_fn: Callable[[Store], list] | None = None,
         caches: list[DevCache] | None = None,
         hiber_fn: Callable[[], HiberStatus] | None = None,
         sample_mem: bool = False, light: str | None = None) -> TickReport:
    """startup_fn(store) returns the current startup items; None skips startup checks (the default).
    caches: package-manager caches to watch; None skips them (the default).
    hiber_fn() returns the hibernation status; None skips the hiberfil.sys suggestion (the default).
    light: a reason (e.g. "on battery (40%)") to keep this tick cheap: quick snapshot, no full-tick
    extras, unless forced. Alerts, the low-disk emergency and policy cleans still run."""
    now = now if now is not None else time.time()
    roots = roots if roots is not None else temp_roots()
    paused = is_paused()

    # 1. snapshot: full when the last full one is old enough
    last_full = store.last_snapshot(full_only=True)
    full = force or last_full is None or now - last_full.ts >= policy.full_every_minutes * 60
    deferred = bool(light and full and not force and last_full is not None)
    if deferred:
        full = False
    # detect() reads the last 6 h and a 20-snapshot baseline: load exactly that, not a week
    prev = store.snapshots(since=now - 6 * 3600 - 600, last_n=BASELINE_SNAPSHOTS)
    snap = take_snapshot(roots, full=full, now=now)
    store.add_snapshot(snap)
    rep = TickReport(snapshot=snap)
    if deferred:
        rep.skipped.append(f"{light}: full snapshot and extras deferred")

    queued_toasts: list[tuple[str, str]] = []

    def say(title: str, body: str) -> None:
        if notify and not dry_run:
            queued_toasts.append((title, body))

    # 2. alerts, with cooldown so one leak is not announced every 15 minutes
    new_alerts: list[Alert] = []
    alert_events: list[dict] = []
    for a in detect(prev, snap, policy):
        if store.recently("alert", a.key, policy.alert_cooldown_hours * 3600, now):
            continue
        rep.alerts.append(a)
        new_alerts.append(a)
        alert_events.append({"kind": "alert", "message": a.message, "key": a.key, "family": a.family,
                             "dry_run": dry_run, "data": {"kind": a.kind, "severity": a.severity}, "ts": now})
    # Also check system drive low disk if TEMP was relocated to another volume
    if sys.platform == "win32" and roots:
        import shutil
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        if os.path.normcase(os.path.splitdrive(roots[0])[0] + "\\") != os.path.normcase(sys_drive):
            try:
                du = shutil.disk_usage(sys_drive)
                if du.total and du.free < policy.low_disk_gb * 1024**3 and not store.recently(
                        "alert", "low-disk-system", policy.alert_cooldown_hours * 3600, now):
                    a = Alert("low-disk-system", "low-disk",
                              f"only {du.free / 1024**3:.1f} GB free on system drive {sys_drive}", severity="crit")
                    rep.alerts.append(a)
                    new_alerts.append(a)
                    alert_events.append({"kind": "alert", "message": a.message, "key": a.key, "family": None,
                                         "dry_run": dry_run, "data": {"kind": a.kind, "severity": a.severity}, "ts": now})
            except OSError:
                pass
    store.add_events(alert_events)
    if len(new_alerts) == 1:
        say("yuma: " + new_alerts[0].kind, new_alerts[0].message)
    elif len(new_alerts) > 1:
        say(f"yuma: {len(new_alerts)} alerts", " | ".join(a.message for a in new_alerts))

    # 3. orphan processes holding temp dirs (batch CPU sampling in one window)
    procs = procs_fn()
    rep.orphans = find_orphans(procs, roots, now, policy.reap_grace_minutes * 60,
                               reparented=policy.reap_reparented)
    to_sample: list[tuple[Orphan, str]] = []
    for o in rep.orphans:
        rule = policy.rule_for(o.name)
        if rule is None or rule.reap == "off":
            continue
        desc = (f"{o.name}: {len(o.procs)} orphan process(es), {o.age_s / 3600:.1f}h old"
                + (" (adopted by the service manager: check before killing)" if o.reparented else ""))
        if rule.reap == "suggest" or paused or dry_run or o.reparented:
            why = ("suggest" if rule.reap == "suggest" or o.reparented
                   else ("paused" if paused else "dry-run"))
            if not store.recently("reap-suggest", o.entry_path, policy.alert_cooldown_hours * 3600, now):
                store.add_event("reap-suggest", f"{desc} [{why}]", key=o.entry_path, family=o.name,
                                dry_run=dry_run, ts=now)
                say("yuma: orphan processes", desc + " (run `yuma reap --execute`)")
            continue
        to_sample.append((o, desc))

    reaped_pids: set[int] = set()
    if to_sample:
        if group_cpu is _ORIG_GROUP_CPU:
            cpus = groups_cpu([o.procs for o, _ in to_sample])
        else:
            cpus = [group_cpu(o.procs) for o, _ in to_sample]
        for (o, desc), cpu in zip(to_sample, cpus):
            o.cpu_percent = cpu
            if o.cpu_percent > policy.reap_max_cpu_percent:
                rep.skipped.append(f"{o.name}: busy ({o.cpu_percent:.0f}% CPU), not reaped")
                continue
            killed = kill_group(o.procs)
            if killed:
                reaped_pids.update(p.pid for p in o.procs)
            rep.reaped.append(o.name)
            store.add_event("reap", desc, key=o.entry_path, family=o.name, ts=now,
                            data={"pids": [p.pid for p in o.procs], "killed": killed})
    if reaped_pids:
        # Remove reaped PIDs from `procs` so step 4 can clean their temp entries in this same tick.
        procs = [p for p in procs if p.pid not in reaped_pids]

    # 3b. startup entries: alert on new ones, feed the boot cost into the health score
    cost = None
    if startup_fn is not None:
        try:
            from yuma.startup import boot_cost
            from yuma.startup_ops import detect_new, startup_alerts
            items = startup_fn(store)
            cost = boot_cost(items)
            if policy.startup_alerts:
                rep.new_startup = startup_alerts(store, detect_new(store, items, now, record=not dry_run), now,
                                                 notify=say if notify else None, dry_run=dry_run)
            elif not dry_run:
                detect_new(store, items, now)
        except Exception as e:  # noqa: BLE001 - a broken startup scan must not stop the cleaner
            rep.skipped.append(f"startup scan failed: {e}")

    # 3c. lightweight memory sampling (when enabled, e.g. real watch ticks) for unified 7-pillar health
    mem_view = _sample_memory_for_watch(store, now, record=not dry_run) if sample_mem else None
    if mem_view and mem_view["percent"] >= policy.memory_alert_pct and not store.recently(
            "alert", "mem-pressure", policy.alert_cooldown_hours * 3600, now):
        mmsg = f"RAM at {mem_view['percent']:.0f}% (limit {policy.memory_alert_pct:g}%)"
        rep.alerts.append(Alert("mem-pressure", "memory", mmsg, severity="warn"))
        store.add_event("alert", mmsg, key="mem-pressure", dry_run=dry_run, ts=now,
                        data={"kind": "memory", "percent": mem_view["percent"]})
        say("yuma: memory", mmsg)
    if (mem_view and mem_view.get("commit_pct") is not None
            and mem_view["commit_pct"] >= policy.memory_commit_alert_pct
            and not store.recently("alert", "mem-commit", policy.alert_cooldown_hours * 3600, now)):
        cmsg = f"Commit charge at {mem_view['commit_pct']:.0f}% (limit {policy.memory_commit_alert_pct:g}%)"
        rep.alerts.append(Alert("mem-commit", "memory", cmsg, severity="crit"))
        store.add_event("alert", cmsg, key="mem-commit", dry_run=dry_run, ts=now,
                        data={"kind": "memory", "commit_pct": mem_view["commit_pct"]})
        say("yuma: memory", cmsg)

    # health score: one number, alert when it drops under the policy floor
    rep.health = compute_health(policy, store.snapshots(since=now - 3 * 86400, totals_only=True),
                                len(rep.orphans), store.runs(since=now - 14 * 86400), now,
                                startup=cost, memory=mem_view)
    if rep.health.score < policy.health_min_score and \
            not store.recently("alert", "health", policy.alert_cooldown_hours * 3600, now):
        worst = max(rep.health.parts, key=lambda p: p.penalty)
        msg = f"health {rep.health.score}/100 ({rep.health.grade}): worst is {worst.name}, {worst.detail}"
        rep.alerts.append(Alert("health", "health", msg, severity="warn"))
        store.add_event("alert", msg, key="health", dry_run=dry_run, ts=now,
                        data={"kind": "health", "severity": "warn", "score": rep.health.score})
        say("yuma: health", msg)

    # 4. policy clean, gated by kill switch, idle/emergency trigger, and minimum gain
    emergency = snap.disk_bytes > 0 and snap.free_bytes < policy.low_disk_gb * 1024**3
    idle = idle_fn() >= policy.idle_minutes * 60
    rep.trigger = "emergency" if emergency else "manual" if force else "logon" if logon else "idle" if idle else "none"
    act_ok = rep.trigger != "none"
    if paused:
        rep.skipped.append("paused: no automatic actions")
        act_ok = False
    may_act = act_ok  # trigger and kill switch only; scratch and caches have their own minimum gain

    reclaimable = _reclaimable(policy, snap if snap.full else (last_full or snap))
    if act_ok and not emergency and not force and not clean_worth_it(reclaimable, policy.min_gain_mb):
        rep.skipped.append(f"clean not worth it yet ({reclaimable // 1024**2} MB < {policy.min_gain_mb:g} MB)")
        act_ok = False

    held = held_entries(procs, roots)
    t_clean = time.monotonic()
    with (AuditLogger() if (audit is None and act_ok and not dry_run) else _NoClose(audit)) as a_log:
        rep.actions = apply_policy(
            policy, roots, store, dry_run=dry_run or not act_ok, held=held,
            audit=a_log,
            quarantine_base=quarantine_base, age_override_days=policy.emergency_age_days if emergency else None,
            only_suggest=not act_ok, record=dry_run or act_ok, now=now)
    if act_ok and not dry_run and rep.actions.acted:
        a = rep.actions
        store.add_run(ts=now, source="watch", target="policy", dry_run=False,
                      duration_s=time.monotonic() - t_clean, workers=io_threads(4), scanned=a.scanned, files=a.files,
                      bytes_freed=a.bytes_freed, bytes_expected=a.bytes_expected, locked=a.locked,
                      locked_bytes=a.locked_bytes, errors=0, quarantine_run=a.quarantine_run,
                      locked_top=a.locked_top)
        if a.quarantine_run:
            store.record_action("quarantine", f"watch policy quarantined {a.files} files", target=a.quarantine_run,
                                reversible=True, undo_data={"run_id": a.quarantine_run},
                                bytes_quarantined=a.bytes_freed, ts=now)
        elif a.bytes_freed:
            store.record_action("clean", f"watch policy deleted {a.files} files", target="policy",
                                bytes_freed=a.bytes_freed, ts=now)
    for p in rep.actions.proposals:  # suggest-level rules: tell the user once per cooldown
        rule = policy.rule_for(p.name)
        if rule and rule.mode == "suggest" and p.status == "proposed" and not dry_run and not store.recently(
                "suggest", p.name, policy.alert_cooldown_hours * 3600, now):
            msg = f"{p.name}: {p.files} files ({p.bytes // 1024**2} MB) older than {p.age_days:g}d could be cleaned"
            store.add_event("suggest", msg, key=p.name, family=p.name, ts=now)
            say("yuma: suggestion", msg)
    if rep.actions.bytes_freed:
        qrun = rep.actions.quarantine_run
        verb = "quarantined" if qrun else "permanently deleted"
        undo_hint = f". Undo: yuma restore {qrun}" if qrun else ""
        say("yuma: cleaned", f"{rep.actions.bytes_freed // 1024**2} MB {verb} ({rep.trigger}){undo_hint}")

    # 5. Stale temp, Claude Code scratch, build caches, package caches, hiberfil.sys (full ticks only)
    if snap.full:
        spent = rep.actions.bytes_freed if rep.actions else 0
        from yuma.inventory import ProcessSnapshot

        psnap = ProcessSnapshot(ts=now, procs=procs)
        for step in (_stale_step, _scratch_step, _builds_step, _caches_step, _hibernate_step, _purge_warn_step,
                     _budget_step):
            try:
                got = step(policy, store, rep, roots, caches, act_ok=may_act, emergency=emergency, user_idle=idle,
                           dry_run=dry_run, now=now, audit=audit, quarantine_base=quarantine_base, say=say, spent=spent,
                           hiber_fn=hiber_fn, sessions=snap.sessions, procs=procs, live_procs_fn=psnap.live_procs)
                if isinstance(got, int) and got > 0:
                    spent += got
            except Exception as e:  # noqa: BLE001 - one broken extra must not stop the tick
                rep.skipped.append(f"{step.__name__.strip('_')} failed: {e}")

    if not dry_run and not paused:
        removed = sweep_stale()
        if removed:
            store.add_event("sweep", f"removed {len(removed)} stale sandbox dir(s)", ts=now)

    # Flush queued notifications via toast_many (single PowerShell invocation on Windows!)
    if queued_toasts and notify and not dry_run:
        toast_many(queued_toasts, sender=notify)

    # Daily coordinated prune instead of hammering SQLite every 15-minute tick
    store.maybe_prune(keep_days=90, every_s=86400.0, now=now)
    return rep
