"""Unified action history and universal `yuma undo` across quarantine, startup, relocate, and hibernate."""
import sys
from dataclasses import dataclass

from yuma.audit import AuditLogger
from yuma.store import Store


@dataclass
class UndoOutcome:
    action_id: int
    kind: str
    ok: bool
    message: str


def undo_action(store: Store, action_id: int | None = None, *, dry_run: bool = False) -> UndoOutcome:
    """Revert a specific reversible action from the unified ledger, or the latest reversible one."""
    if action_id is None:
        items = store.list_actions(limit=1, reversible_only=True)
        if not items:
            return UndoOutcome(0, "none", False, "No reversible actions found in history.")
        act = items[0]
    else:
        act = store.get_action(action_id)
        if act is None:
            return UndoOutcome(action_id, "unknown", False, f"Action #{action_id} not found.")
        if not act["reversible"]:
            return UndoOutcome(action_id, act["kind"], False, f"Action #{action_id} ({act['kind']}) is not reversible.")
        if act["undone"]:
            return UndoOutcome(action_id, act["kind"], False, f"Action #{action_id} was already undone.")

    aid = act["id"]
    kind = act["kind"]
    ud = act.get("undo_data") or {}

    if dry_run:
        return UndoOutcome(aid, kind, True, f"Would undo #{aid} ({kind}): {act['summary']}")

    if kind == "quarantine":
        from yuma.quarantine import restore_detailed

        run_id = ud.get("run_id") or act["target"]
        try:
            restored, problems, restored_bytes = restore_detailed(run_id)
        except (FileNotFoundError, ValueError) as e:
            return UndoOutcome(aid, kind, False, str(e))
        store.mark_action_undone(aid)
        store.add_event("restore", f"undid action #{aid}: restored {restored} file(s) from {run_id}",
                        key=run_id, data={"files": restored, "bytes": restored_bytes, "problems": len(problems)})
        with AuditLogger() as alog:
            alog.log_event("quarantine", restored, restored_bytes, action="restore")
        msg = f"Restored {restored} file(s) from quarantine run {run_id}"
        if problems:
            msg += f" ({len(problems)} skipped/problem(s))"
        return UndoOutcome(aid, kind, True, msg)

    if kind == "startup":
        if sys.platform != "win32":
            return UndoOutcome(aid, kind, False, "Startup undo is Windows-only.")
        from yuma.startup import WinBackend, scan
        from yuma.startup_ops import toggle

        b = WinBackend()
        key = ud.get("key") or act["target"]
        before = ud.get("before") or {}
        items = scan(b, deep=False)
        item = next((i for i in items if i.key == key), None)
        if item is None:
            return UndoOutcome(aid, kind, False, f"Startup entry {key} no longer exists.")
        want = bool(before.get("enabled", True))
        res = toggle(store, b, item, want, force=True, via="undo", restore=before,
                     action="undo-" + ("enable" if want else "disable"))
        if res.ok and res.status == "changed":
            if ud.get("startup_log_id"):
                store.startup_log_mark_undone(int(ud["startup_log_id"]))
            store.mark_action_undone(aid)
        return UndoOutcome(aid, kind, res.ok, res.message)

    if kind == "relocate":
        if sys.platform != "win32":
            return UndoOutcome(aid, kind, False, "Relocate undo is Windows-only.")
        from yuma import relocate

        restored = relocate.undo(relocate.RegEnv())
        store.mark_action_undone(aid)
        store.add_event("relocate_undo", f"restored {len(restored)} relocated env variable(s)")
        return UndoOutcome(aid, kind, True, f"Restored {len(restored)} environment variable(s).")

    if kind == "hibernate":
        if sys.platform != "win32":
            return UndoOutcome(aid, kind, False, "Hibernate undo is Windows-only.")
        from yuma import hibernate
        from yuma.admin import is_admin

        prev_mode = ud.get("previous_mode") or "full"
        ok, detail = hibernate.apply(prev_mode, admin=is_admin())
        if ok:
            store.mark_action_undone(aid)
        return UndoOutcome(aid, kind, ok, f"Switched hibernation back to {prev_mode}" if ok else detail)

    return UndoOutcome(aid, kind, False, f"No undo handler for action kind '{kind}'.")
