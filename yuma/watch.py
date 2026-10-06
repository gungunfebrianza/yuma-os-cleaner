"""The proactive loop: observe, detect, alert, and (only where policy allows) act.

One `tick` does, in order: snapshot, alerts, orphan processes, policy clean. Actions that modify
anything (kill, quarantine, delete) are skipped when the PAUSE file exists or dry_run is set.
Quarantine/delete rules only run while the user is idle, in an emergency (low disk), at logon,
or when forced; otherwise they degrade to suggestions.
"""
import ctypes
import sys
import time
from dataclasses import dataclass, field
from typing import Callable

from yuma.actions import ActionReport, apply_policy
from yuma.audit import AuditLogger
from yuma.detect import Alert, detect
from yuma.forecast import clean_worth_it
from yuma.health import Health, compute_health
from yuma.paths import temp_roots
from yuma.policy import Policy, is_paused
from yuma.procs import Orphan, describe, find_orphans, group_cpu, held_entries, kill_group, list_procs
from yuma.sandbox import sweep_stale
from yuma.snapshot import Snapshot, take_snapshot
from yuma.store import Store


def idle_seconds() -> float:
    """Seconds since the last keyboard/mouse input. 0 when it cannot be read."""
    if sys.platform != "win32":
        return 0.0

    class LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

    info = LASTINPUTINFO(ctypes.sizeof(LASTINPUTINFO), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(info)):
        return 0.0
    return max(0.0, (ctypes.windll.kernel32.GetTickCount() - info.dwTime) / 1000.0)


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


def _reclaimable(policy: Policy, snap: Snapshot) -> int:
    """Upper bound of what quarantine/delete rules could free, from snapshot bytes."""
    total = 0
    for fam in snap.families.values():
        rule = policy.rule_for(fam.sample or fam.family)
        if rule and rule.level() >= 2:
            total += fam.bytes
    return total


def tick(policy: Policy, store: Store, *, roots: list[str] | None = None, now: float | None = None,
         dry_run: bool = False, force: bool = False, logon: bool = False,
         notify: Callable[[str, str], object] | None = None, idle_fn: Callable[[], float] = idle_seconds,
         procs_fn=list_procs, audit: AuditLogger | None = None, quarantine_base=None,
         startup_fn: Callable[[Store], list] | None = None) -> TickReport:
    """startup_fn(store) returns the current startup items; None skips startup checks (the default)."""
    now = now if now is not None else time.time()
    roots = roots if roots is not None else temp_roots()
    paused = is_paused()

    # 1. snapshot: full when the last full one is old enough
    last_full = store.last_snapshot(full_only=True)
    full = force or last_full is None or now - last_full.ts >= policy.full_every_minutes * 60
    prev = store.snapshots(since=now - 7 * 86400)
    snap = take_snapshot(roots, full=full, now=now)
    store.add_snapshot(snap)
    rep = TickReport(snapshot=snap)

    def say(title: str, body: str) -> None:
        if notify and not dry_run:
            notify(title, body)

    # 2. alerts, with cooldown so one leak is not announced every 15 minutes
    for a in detect(prev, snap, policy):
        if store.recently("alert", a.key, policy.alert_cooldown_hours * 3600, now):
            continue
        rep.alerts.append(a)
        store.add_event("alert", a.message, key=a.key, family=a.family, dry_run=dry_run,
                        data={"kind": a.kind, "severity": a.severity}, ts=now)
        say("yuma: " + a.kind, a.message)

    # 3. orphan processes holding temp dirs
    procs = procs_fn()
    rep.orphans = find_orphans(procs, roots, now, policy.reap_grace_minutes * 60)
    for o in rep.orphans:
        rule = policy.rule_for(o.name)
        if rule is None or rule.reap == "off":
            continue
        desc = f"{o.name}: {len(o.procs)} orphan process(es), {o.age_s / 3600:.1f}h old"
        if rule.reap == "suggest" or paused or dry_run:
            why = "suggest" if rule.reap == "suggest" else ("paused" if paused else "dry-run")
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
    rep.health = compute_health(policy, prev + [snap], len(rep.orphans), store.runs(since=now - 14 * 86400), now,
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
        say("yuma: cleaned", f"{rep.actions.bytes_freed // 1024**2} MB quarantined/deleted "
                             f"({rep.trigger}). Undo: yuma restore {rep.actions.quarantine_run}")

    if not dry_run and not paused:
        removed = sweep_stale()
        if removed:
            store.add_event("sweep", f"removed {len(removed)} stale sandbox dir(s)", ts=now)
    store.prune()
    return rep
