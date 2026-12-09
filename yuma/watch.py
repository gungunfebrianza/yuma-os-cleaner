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
from yuma.devcache import SIZE_TTL_S, DevCache, clear, survey
from yuma.forecast import clean_worth_it
from yuma.health import Health, compute_health
from yuma.hibernate import HiberStatus
from yuma.paths import temp_roots
from yuma.policy import Policy, is_paused
from yuma.procs import Orphan, find_orphans, group_cpu, held_entries, kill_group, list_procs
from yuma.quarantine import Quarantine, purge
from yuma.runlog import record_clean
from yuma.sandbox import sweep_stale
from yuma.live import processes
from yuma.owners import shared_index
from yuma.scratch import find_sessions, mark_live, remove_emptied, scratch_root, split, target_for
from yuma.snapshot import Snapshot, take_snapshot
from yuma.store import Store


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


def linux_idle_seconds() -> float:
    """GNOME (X11 or Wayland) through Mutter's IdleMonitor, else xprintidle on X11. 0 when there
    is no desktop session to ask (a server, or a timer started before login): never idle, so
    automatic cleaning waits for a manual, logon or emergency trigger."""
    out = _run_quiet(["gdbus", "call", "--session", "--dest", "org.gnome.Mutter.IdleMonitor",
                      "--object-path", "/org/gnome/Mutter/IdleMonitor/Core",
                      "--method", "org.gnome.Mutter.IdleMonitor.GetIdletime"])
    ms = parse_gdbus_uint(out) if out else None
    if ms is None:
        out = _run_quiet(["xprintidle"])
        try:
            ms = int(out.strip()) if out else None
        except ValueError:
            ms = None
    return ms / 1000.0 if ms is not None else 0.0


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
                  procs: list | None = None, **_kw) -> None:
    """Idle Claude Code sessions. Same gates as the temp clean (trigger, PAUSE, min gain), the
    per-run cap is shared with it, and the oldest sessions go first."""
    if policy.scratch_mode == "observe":
        return
    root = scratch_root(roots)
    if root is None:
        return
    hours = policy.scratch_emergency_idle_hours if emergency else policy.scratch_age_days * 24
    if sessions is None:  # the full snapshot of this tick already measured them: reuse, do not walk again
        sessions = find_sessions(root)
    mark_live(sessions, processes(procs))  # reuses this tick's process list, reads only working dirs
    idle, _active = split(sessions, 0, now, min_idle_hours=hours)
    total = sum(s.bytes for s in idle)
    if not idle or (total < policy.min_gain_mb * 1024**2 and not emergency and rep.trigger != "manual"):
        return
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
        return

    cap = int(policy.max_gb_per_run * 1024**3) - spent
    chosen, used = [], 0
    for s in sorted(idle, key=lambda s: s.last_active):
        if used + s.bytes > cap:
            break
        chosen.append(s)
        used += s.bytes
    if not chosen:
        rep.skipped.append(f"scratch: would exceed {policy.max_gb_per_run:g} GB per-run cap")
        return
    q = None
    if mode == "quarantine":
        purge(policy.keep_days, quarantine_base)
        q = Quarantine(quarantine_base)
    res = clean_target(target_for(chosen), min_age_days=hours / 24, dry_run=False,
                       audit_logger=audit if audit is not None else AuditLogger(), quarantine=q, walk_threads=4)
    removed = remove_emptied(chosen)
    record_clean(store, res, workers=8, source="watch", dry_run=False, quarantine_run=q.run_id if q else None, ts=now)
    done = f"{mode} Claude Code scratch: {removed} session(s), {res.deleted} files, {res.bytes_freed // 1024**2} MB"
    store.add_event("action", done, key="claude-scratch", ts=now,
                    data={"sessions": removed, "files": res.deleted, "bytes": res.bytes_freed,
                          "quarantine_run": q.run_id if q else None})
    rep.extras.append(done)
    if res.bytes_freed:
        say("yuma: cleaned", done + (f". Undo: yuma restore {q.run_id}" if q else ""))


def _caches_step(policy: Policy, store: Store, rep: TickReport, _roots, caches: list[DevCache] | None, *,
                 act_ok: bool, user_idle: bool, dry_run: bool, now: float, say: Callable[[str, str], None],
                 **_kw) -> None:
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
    if policy.caches_mode == "suggest" or not can_clear or dry_run:
        rep.extras.append(f"{msg} [{'suggest' if policy.caches_mode == 'suggest' else 'dry-run' if dry_run else 'waiting'}]")
        if dry_run:
            store.add_event("proposal", f"clear {msg}", key="caches", dry_run=True, ts=now)
        elif policy.caches_mode == "suggest":
            store.add_event("suggest", msg, key="caches", ts=now)
            say("yuma: suggestion", msg + " (run `yuma caches --execute`)")
        return

    audit = AuditLogger()
    freed, failed = 0, []
    for s in found:
        r = clear(s)
        freed += r.freed
        if r.freed:
            audit.log_delete(f"cache_{r.name}", s.path, r.freed)
        if not r.ok:
            failed.append(f"{r.name}: {r.detail}")
    audit.flush()
    done = f"cleared package caches: {freed // 1024**2} MB" + (f"; failed {'; '.join(failed)}" if failed else "")
    store.add_event("action", done, key="caches", ts=now,
                    data={"caches": [s.cache.name for s in found], "bytes": freed, "failed": failed})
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


def _reclaimable(policy: Policy, snap: Snapshot) -> int:
    """Upper bound of what quarantine/delete rules could free, from snapshot bytes."""
    total = 0
    for fam in snap.families.values():
        rule = policy.rule_for(fam.sample or fam.family)
        if rule and rule.level() >= 2:
            total += fam.bytes
    return total


WATCH_LOG_MAX = 1024**2  # watch.log (the service's stdout, appended by systemd/launchd) rotates past this


def rotate_log(path, max_bytes: int = WATCH_LOG_MAX) -> bool:
    """Moves path to path.1 (replacing the previous one) once it is larger than max_bytes. The
    service manager opens the log afresh for every run, so the next run starts a new file."""
    try:
        if os.path.getsize(path) <= max_bytes:
            return False
        os.replace(path, f"{path}.1")
        return True
    except OSError:
        return False


def tick(policy: Policy, store: Store, *, roots: list[str] | None = None, **kw) -> TickReport:
    """One /proc scan serves every clean of the tick (see owners.shared_index)."""
    roots = roots if roots is not None else temp_roots()
    with shared_index(roots):
        return _tick(policy, store, roots=roots, **kw)


def _tick(policy: Policy, store: Store, *, roots: list[str] | None = None, now: float | None = None,
         dry_run: bool = False, force: bool = False, logon: bool = False,
         notify: Callable[[str, str], object] | None = None, idle_fn: Callable[[], float] = idle_seconds,
         procs_fn=list_procs, audit: AuditLogger | None = None, quarantine_base=None,
         startup_fn: Callable[[Store], list] | None = None,
         caches: list[DevCache] | None = None,
         hiber_fn: Callable[[], HiberStatus] | None = None) -> TickReport:
    """startup_fn(store) returns the current startup items; None skips startup checks (the default).
    caches: package-manager caches to watch; None skips them (the default).
    hiber_fn() returns the hibernation status; None skips the hiberfil.sys suggestion (the default)."""
    now = now if now is not None else time.time()
    roots = roots if roots is not None else temp_roots()
    paused = is_paused()

    # 1. snapshot: full when the last full one is old enough
    last_full = store.last_snapshot(full_only=True)
    full = force or last_full is None or now - last_full.ts >= policy.full_every_minutes * 60
    # detect() reads the last 6 h and a 20-snapshot baseline: load exactly that, not a week
    prev = store.snapshots(since=now - 6 * 3600 - 600, last_n=BASELINE_SNAPSHOTS)
    snap = take_snapshot(roots, full=full, now=now)
    store.add_snapshot(snap)
    rep = TickReport(snapshot=snap)

    def say(title: str, body: str) -> None:
        if notify and not dry_run:
            notify(title, body)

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
    store.add_events(alert_events)
    if len(new_alerts) == 1:
        say("yuma: " + new_alerts[0].kind, new_alerts[0].message)
    elif len(new_alerts) > 1:
        say(f"yuma: {len(new_alerts)} alerts", " | ".join(a.message for a in new_alerts))

    # 3. orphan processes holding temp dirs
    procs = procs_fn()
    rep.orphans = find_orphans(procs, roots, now, policy.reap_grace_minutes * 60,
                               reparented=policy.reap_reparented)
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
        o.cpu_percent = group_cpu(o.procs)
        if o.cpu_percent > policy.reap_max_cpu_percent:
            rep.skipped.append(f"{o.name}: busy ({o.cpu_percent:.0f}% CPU), not reaped")
            continue
        kill_group(o.procs)
        rep.reaped.append(o.name)
        store.add_event("reap", desc, key=o.entry_path, family=o.name, ts=now,
                        data={"pids": [p.pid for p in o.procs]})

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
                                                 notify=notify, dry_run=dry_run)
            elif not dry_run:
                detect_new(store, items, now)
        except Exception as e:  # noqa: BLE001 - a broken startup scan must not stop the cleaner
            rep.skipped.append(f"startup scan failed: {e}")

    # health score: one number, alert when it drops under the policy floor
    rep.health = compute_health(policy, store.snapshots(since=now - 3 * 86400, totals_only=True),
                                len(rep.orphans), store.runs(since=now - 14 * 86400), now,
                                startup=cost)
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
    rep.actions = apply_policy(
        policy, roots, store, dry_run=dry_run or not act_ok, held=held,
        audit=audit if audit is not None else (AuditLogger() if act_ok and not dry_run else None),
        quarantine_base=quarantine_base, age_override_days=policy.emergency_age_days if emergency else None,
        only_suggest=not act_ok, record=dry_run or act_ok, now=now)
    if act_ok and not dry_run and rep.actions.acted:
        a = rep.actions
        store.add_run(ts=now, source="watch", target="policy", dry_run=False,
                      duration_s=time.monotonic() - t_clean, workers=4, scanned=a.scanned, files=a.files,
                      bytes_freed=a.bytes_freed, bytes_expected=a.bytes_expected, locked=a.locked,
                      locked_bytes=a.locked_bytes, errors=0, quarantine_run=a.quarantine_run,
                      locked_top=a.locked_top)
    for p in rep.actions.proposals:  # suggest-level rules: tell the user once per cooldown
        rule = policy.rule_for(p.name)
        if rule and rule.mode == "suggest" and p.status == "proposed" and not dry_run and                 not store.recently("suggest", p.name, policy.alert_cooldown_hours * 3600, now):
            msg = f"{p.name}: {p.files} files ({p.bytes // 1024**2} MB) older than {p.age_days:g}d could be cleaned"
            store.add_event("suggest", msg, key=p.name, family=p.name, ts=now)
            say("yuma: suggestion", msg)
    if rep.actions.bytes_freed:
        qrun = rep.actions.quarantine_run
        verb = "quarantined" if qrun else "permanently deleted"
        undo_hint = f". Undo: yuma restore {qrun}" if qrun else ""
        say("yuma: cleaned", f"{rep.actions.bytes_freed // 1024**2} MB {verb} ({rep.trigger}){undo_hint}")

    # 5. Claude Code scratch, package caches, hiberfil.sys: the first two walk folders, so full ticks only
    if snap.full:
        spent = rep.actions.bytes_freed if rep.actions else 0
        for step in (_scratch_step, _caches_step, _hibernate_step):
            try:
                step(policy, store, rep, roots, caches, act_ok=may_act, emergency=emergency, user_idle=idle,
                     dry_run=dry_run, now=now, audit=audit, quarantine_base=quarantine_base, say=say, spent=spent,
                     hiber_fn=hiber_fn, sessions=snap.sessions, procs=procs)
            except Exception as e:  # noqa: BLE001 - one broken extra must not stop the tick
                rep.skipped.append(f"{step.__name__.strip('_')} failed: {e}")

    if not dry_run and not paused:
        removed = sweep_stale()
        if removed:
            store.add_event("sweep", f"removed {len(removed)} stale sandbox dir(s)", ts=now)
    store.prune()
    return rep
