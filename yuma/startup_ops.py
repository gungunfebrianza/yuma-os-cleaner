"""Startup apps, the policy side: guarded toggles, change log with undo, profiles, new-entry detection,
usage tracking and suggestions. The scanning and the raw on/off live in yuma.startup.

Rules every change follows:
  - protected entries (security, drivers, input, Winlogon) are never disabled without `force`
  - machine-wide entries need admin; without it the change is refused up front, not half done
  - every change is logged with its before and after state, so `undo` can put it back
  - dry_run decides and logs nothing that changes the machine
"""
import sys
import time
from dataclasses import dataclass

from yuma import bootperf, startup as _startup_mod
from yuma.paths import state_dir
from yuma.startup import StartupItem, WinBackend, boot_cost, scan, set_state
from yuma.startup_kb import PROFILE_DISABLES
from yuma.store import Store

BUILTIN_PROFILES = {
    "minimal": "disable every optional or unknown app; keep security, drivers and input",
    "gaming": "disable updaters, cloud sync, office, media, vendor utilities and browser preloaders",
    "work": "disable game launchers, media players and consumer Windows apps",
}


@dataclass
class Result:
    key: str
    name: str
    ok: bool
    status: str  # changed | noop | dry-run | refused-protected | refused-admin | refused-unsupported | error | missing
    message: str
    log_id: int | None = None

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def state_of(item: StartupItem) -> dict:
    s = {"enabled": item.enabled}
    if item.source == "service":
        s.update(start=item.extra.get("start"), delayed=item.extra.get("delayed", False))
    return s


def toggle(store: Store, b, item: StartupItem, enabled: bool, *, dry_run: bool = False, force: bool = False,
           via: str = "cli", is_admin: bool | None = None, restore: dict | None = None,
           action: str | None = None) -> Result:
    verb = "enable" if enabled else "disable"
    action = action or verb
    admin = b.is_admin() if is_admin is None else is_admin
    mk = lambda ok, status, msg, lid=None: Result(item.key, item.name, ok, status, msg, lid)  # noqa: E731

    if item.enabled == enabled:
        return mk(True, "noop", f"{item.name} is already {'enabled' if enabled else 'disabled'}")
    if not item.can_toggle:
        return mk(False, "refused-unsupported", f"{item.name}: {item.source} entries cannot be toggled")
    if item.protected and not enabled and not force:
        return mk(False, "refused-protected",
                  f"{item.name} is protected ({item.category}: {item.note or 'system or security component'}); "
                  f"use force to override")
    if item.needs_admin and not admin:
        return mk(False, "refused-admin", f"{item.name}: needs an elevated (administrator) session")

    before = state_of(item)
    after = {**before, "enabled": enabled}
    if dry_run:
        lid = store.startup_log_add(key=item.key, name=item.name, source=item.source, action=action, before=before,
                                    after=after, ok=True, dry_run=True, via=via, detail="dry-run")
        return mk(True, "dry-run", f"would {verb} {item.name}", lid)
    if enabled and item.source == "service" and restore is None:
        orig_start, orig_delayed = store.startup_service_original_start(item.key)
        if orig_start in (2, 3):
            restore = {"start": orig_start, "delayed": orig_delayed}
    # Write-ahead: the undo record exists before the change does. A crash between the two leaves a
    # record of a change that may or may not have happened; undoing it restores `before` either way.
    lid = store.startup_log_add(key=item.key, name=item.name, source=item.source, action=action, before=before,
                                after=after, ok=True, via=via, detail="pending")
    try:
        set_state(b, item, enabled, restore=restore)
    except Exception as e:  # noqa: BLE001 - report any backend failure, never crash the caller
        store.startup_log_settle(lid, ok=False, after=None, detail=str(e)[:300])
        return mk(False, "error", f"{item.name}: {e}", lid)
    store.startup_log_settle(lid, ok=True, after=after, detail="")
    store.add_event("startup", f"{action} {item.name} ({item.source}, via {via})", key=item.key,
                    data={"source": item.source, "enabled": enabled})
    if not action.startswith("undo-"):
        try:
            store.record_action(
                "startup", f"{action} startup {item.name}", target=item.key, reversible=True,
                undo_data={"startup_log_id": lid, "key": item.key, "name": item.name, "before": before},
            )
        except Exception:  # noqa: BLE001
            pass
    return mk(True, "changed", f"{verb}d {item.name}", lid)


def undo(store: Store, b, items: list[StartupItem], count: int = 1, *, is_admin: bool | None = None,
         dry_run: bool = False, via: str = "cli") -> list[Result]:
    """Revert the last `count` changes, newest first. Tracks in-memory item state across steps
    so toggling the same item twice in one undo batch works, and never marks a noop as undone."""
    by_key = {i.key: i for i in items}
    out = []
    for entry in store.startup_log(limit=count * 4 + 20, undoable_only=True)[:count]:
        item = by_key.get(entry["key"])
        if item is None:
            out.append(Result(entry["key"], entry["name"], False, "missing", f"{entry['name']}: entry no longer exists"))
            continue
        want = bool(entry["before"]["enabled"])
        res = toggle(store, b, item, want, dry_run=dry_run, via=via, is_admin=is_admin, force=True,
                     restore=entry["before"], action="undo-" + ("enable" if want else "disable"))
        if res.ok and res.status == "changed" and not dry_run:
            item.enabled = want  # keep snapshot fresh for subsequent entries touching the same key
            store.startup_log_mark_undone(entry["id"])
        out.append(res)
    return out


# ---------------------------------------------------------------------------------------------
# profiles
# ---------------------------------------------------------------------------------------------
def _profiles_file():
    return state_dir() / "startup_profiles.json"


def load_profiles() -> dict:
    """Saved profiles. A corrupt file is an error, not {}: the next save would wipe every profile."""
    from yuma.fsio import load_json_state

    return load_json_state(_profiles_file())


def _write_profiles_atomic(data: dict) -> None:
    from yuma.fsio import save_json_state

    save_json_state(_profiles_file(), data)


def save_profile(name: str, items: list[StartupItem]) -> dict:
    """Remember which items are on and off right now."""
    from yuma.fsio import state_lock

    togglable = [i for i in items if i.can_toggle]
    prof = {"enabled": [i.key for i in togglable if i.enabled], "disabled": [i.key for i in togglable if not i.enabled],
            "saved": time.time()}
    with state_lock("startup_profiles"):
        all_profiles = load_profiles()
        all_profiles[name] = prof
        _write_profiles_atomic(all_profiles)
    return prof


def delete_profile(name: str) -> bool:
    from yuma.fsio import state_lock

    with state_lock("startup_profiles"):
        profiles = load_profiles()
        if name not in profiles:
            return False
        del profiles[name]
        _write_profiles_atomic(profiles)
    return True


def profile_names() -> list[str]:
    return [*BUILTIN_PROFILES, *(n for n in load_profiles() if n not in BUILTIN_PROFILES)]


def plan_profile(name: str, items: list[StartupItem]) -> list[tuple[StartupItem, bool]]:
    """[(item, wanted_enabled)] for items whose state must change. Raises KeyError for an unknown profile."""
    plan = []
    if name in BUILTIN_PROFILES:
        cats = PROFILE_DISABLES.get(name)
        for it in items:
            if not it.can_toggle or not it.enabled or it.protected or it.verdict == "keep":
                continue
            if name == "minimal" or (cats and it.category in cats):
                plan.append((it, False))
        return plan
    prof = load_profiles()[name]
    on, off = set(prof.get("enabled", [])), set(prof.get("disabled", []))
    for it in items:
        if not it.can_toggle:
            continue
        if it.key in on and not it.enabled:
            plan.append((it, True))
        elif it.key in off and it.enabled and not it.protected:
            plan.append((it, False))
    return plan


def apply_profile(store: Store, b, items: list[StartupItem], name: str, *, dry_run: bool = False,
                  is_admin: bool | None = None, via: str = "cli") -> list[Result]:
    return [toggle(store, b, it, want, dry_run=dry_run, is_admin=is_admin, via=via)
            for it, want in plan_profile(name, items)]


# ---------------------------------------------------------------------------------------------
# history: new entries, usage, suggestions
# ---------------------------------------------------------------------------------------------
def detect_new(store: Store, items: list[StartupItem], now: float, *, record: bool = True) -> list[StartupItem]:
    """Items not seen in any earlier scan. The very first scan only seeds the baseline (nothing is 'new')."""
    seen = store.startup_seen_all()
    new = [i for i in items if i.key not in seen] if seen else []
    if record:
        store.startup_seen_upsert([(i.key, i.name, i.source, i.command) for i in items], now)
    return new


def visible_window_pids() -> set[int]:
    """PIDs owning a visible, titled top-level window. Empty when it cannot be read."""
    if sys.platform != "win32":
        return set()
    from yuma._win32 import visible_window_pids as _win_visible

    return _win_visible()


def update_usage(store: Store, items: list[StartupItem], now: float, procs: dict, window_pids: set[int]) -> None:
    rows = []
    for it in items:
        if not it.can_toggle or not it.target:
            continue
        p = procs.get(it.target.lower())
        running = bool(p)
        window = running and any(pid in window_pids for pid in p["pids"])
        rows.append((it.key, now, running, window))
    store.startup_usage_bump_many(rows)


def attach_usage(store: Store, items: list[StartupItem], now: float, min_days: float = 7.0) -> None:
    """unused_days = how long an enabled, running app has had no visible window (tracked at least min_days)."""
    usage = store.startup_usage_all()
    for it in items:
        u = usage.get(it.key)
        if not u or not it.enabled or not u["running_samples"] or now - u["first_seen"] < min_days * 86400:
            continue
        ref = u["last_window"] or u["first_seen"]
        days = (now - ref) / 86400
        if days >= min_days:
            it.unused_days = round(days, 1)
            it.note = (it.note + " " if it.note else "") + f"Runs at every start but showed no window for {days:.0f} days."


def scan_with_history(store: Store, b=None, *, now: float | None = None, track: bool = True,
                      include_system: bool = False, unused_days: float = 7.0) -> list[StartupItem]:
    """Full scan plus usage tracking. `track=False` leaves the usage table alone (read-only callers)."""
    b = b or WinBackend()
    now = now if now is not None else time.time()
    try:
        procs = _startup_mod.running_stats()
    except Exception:  # noqa: BLE001
        procs = {}
    items = scan(b, include_system=include_system, yuma_touched=store.startup_touched_services(),
                 measured=bootperf.measured_by_target(store), procs=procs)
    if track:
        try:
            bootperf.record_boot(store, items)
            bootperf.ingest_windows(store, b)
        except Exception:  # noqa: BLE001 - boot history is a bonus signal
            pass
        try:
            update_usage(store, items, now, procs, visible_window_pids())
        except Exception:  # noqa: BLE001 - usage is a bonus signal
            pass
    attach_usage(store, items, now, unused_days)
    return items


def suggestions(items: list[StartupItem]) -> list[dict]:
    """What to turn off and why, strongest reason first. Never includes protected or untoggleable entries."""
    out = []
    for it in items:
        if not it.can_toggle or not it.enabled or it.protected:
            continue
        if it.dead:
            out.append({"key": it.key, "name": it.name, "why": "broken: target file is missing", "rank": 0})
        elif it.suspicious:
            out.append({"key": it.key, "name": it.name, "why": "suspicious: " + "; ".join(it.suspicious), "rank": 1})
        elif it.unused_days:
            out.append({"key": it.key, "name": it.name, "why": f"no window for {it.unused_days:g} days", "rank": 2})
        elif it.impact == "high" and it.verdict == "optional":
            out.append({"key": it.key, "name": it.name, "why": "high boot impact and optional", "rank": 3})
        elif it.verdict == "optional" and it.category in ("updater", "cloud", "game", "chat"):
            out.append({"key": it.key, "name": it.name, "why": f"optional {it.category}: {it.note}", "rank": 4})
    return sorted(out, key=lambda s: (s["rank"], s["name"].lower()))


def startup_alerts(store: Store, new: list[StartupItem], now: float, notify=None, dry_run: bool = False) -> list[str]:
    msgs = []
    for it in new:
        who = it.publisher or ("unsigned" if it.signed is False else "unknown publisher")
        flag = f" [{'; '.join(it.suspicious)}]" if it.suspicious else ""
        msg = f"new startup entry: {it.name} ({it.source}, {who}){flag}"
        msgs.append(msg)
        store.add_event("startup-new", msg, key=it.key, dry_run=dry_run, ts=now,
                        data={"source": it.source, "suspicious": it.suspicious, "command": it.command[:200]})
        if notify and not dry_run:
            notify("yuma: new startup app", msg + f". Turn off: yuma startup disable \"{it.key}\"")
    return msgs


__all__ = ["Result", "toggle", "undo", "apply_profile", "plan_profile", "save_profile", "delete_profile",
           "load_profiles", "profile_names", "detect_new", "scan_with_history", "suggestions", "startup_alerts",
           "boot_cost", "BUILTIN_PROFILES"]
