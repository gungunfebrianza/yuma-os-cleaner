"""Automatic clean driven by policy rules. Every decision is logged; dry_run changes nothing.

Guards, in order: rule must match and be quarantine/delete, entry must not be held by a live
process, only files older than the rule's age are touched (clean_target enforces it per file),
and the run stops at the GB cap. Suggest-level rules only produce proposals.
"""
import os
import stat as statmod
import time
from dataclasses import dataclass, field

from yuma.audit import AuditLogger
from yuma.cleaner import CleanPlan, clean_target, _remove_one, check_sandbox, disk_size, is_reparse_point
from yuma.owners import dir_prefixes, open_file_index, shared_index
from yuma.platforms import IS_LINUX
from yuma.policy import Policy
from yuma.procs import ProcInfo, held_key
from yuma.quarantine import Quarantine, purge
from yuma.snapshot import list_entries
from yuma.store import Store
from yuma.targets import Target


@dataclass
class Proposal:
    name: str
    path: str
    mode: str
    files: int
    bytes: int
    age_days: float
    status: str = "proposed"  # proposed | done | held | capped | locked-all
    detail: str = ""


@dataclass
class ActionReport:
    proposals: list[Proposal] = field(default_factory=list)
    bytes_freed: int = 0
    files: int = 0
    quarantine_run: str | None = None
    dry_run: bool = True
    scanned: int = 0
    locked: int = 0
    locked_bytes: int = 0
    bytes_expected: int = 0
    locked_top: list[dict] = field(default_factory=list)

    @property
    def acted(self) -> list[Proposal]:
        return [p for p in self.proposals if p.status == "done"]


def _eligible_file(path: str, st: os.stat_result, age_days: float, now: float) -> bool:
    return st.st_mtime <= now - age_days * 86400


def apply_policy(policy: Policy, roots: list[str], store: Store | None, *, dry_run: bool, **kw) -> ActionReport:
    """One /proc scan serves the whole pass (see owners.shared_index), not one per entry."""
    with shared_index(roots):
        return _apply_policy(policy, roots, store, dry_run=dry_run, **kw)


def _apply_policy(policy: Policy, roots: list[str], store: Store | None, *, dry_run: bool,
                 held: dict[str, list[ProcInfo]] | None = None, audit: AuditLogger | None = None,
                 quarantine_base=None, age_override_days: float | None = None,
                 only_suggest: bool = False, record: bool = True, now: float | None = None) -> ActionReport:
    """held: normalized entry path -> live processes (from procs.held_entries).
    only_suggest: treat quarantine/delete rules as suggest (used when the user is not idle).
    record: write the decisions to the event log."""
    now = now if now is not None else time.time()
    held = held or {}
    report = ActionReport(dry_run=dry_run)
    cap = int(policy.max_gb_per_run * 1024**3)
    q: Quarantine | None = None
    purged = False

    for path, name, st in list_entries(roots):
        rule = policy.rule_for(name)
        if rule is None or rule.level() < 1:
            continue
        age = rule.age_days if age_override_days is None else min(rule.age_days, age_override_days)
        is_dir = statmod.S_ISDIR(st.st_mode)
        mode = "suggest" if only_suggest and rule.level() >= 2 else rule.mode

        # Check held BEFORE walking the folder to avoid wasted I/O on active directories.
        holders = held.get(held_key(path))
        if holders:
            report.proposals.append(Proposal(
                name, path, mode, 0, 0, age, status="held",
                detail="in use by live process: " + ", ".join(f"{p.name}({p.pid})" for p in holders[:3]),
            ))
            continue

        # size what is eligible once and reuse the collected plan if we execute (no double walk)
        plan: CleanPlan | None = None
        if is_dir:
            plan = CleanPlan()
            pre = clean_target(Target("policy", [path], "", literal=True, own_only=IS_LINUX),
                               min_age_days=age, dry_run=True, walk_threads=4, collect_plan=plan)
            files, size = pre.deleted, pre.bytes_freed
        else:
            sz = disk_size(path, st)
            files, size = (1, sz) if _eligible_file(path, st, age, now) else (0, 0)
        if files == 0:
            continue

        prop = Proposal(name, path, mode, files, size, age)
        report.proposals.append(prop)

        if mode in ("suggest", "observe"):
            continue
        if report.bytes_freed + size > cap:
            prop.status, prop.detail = "capped", f"would exceed {policy.max_gb_per_run:g} GB per-run cap"
            continue
        if dry_run:
            continue

        if mode == "quarantine":
            if not purged:
                purge(policy.keep_days, quarantine_base)
                purged = True
            if q is None:
                q = Quarantine(quarantine_base)
                report.quarantine_run = q.run_id
        if is_dir:
            res = clean_target(Target("policy", [path], "", literal=True, own_only=IS_LINUX),
                               min_age_days=age, dry_run=False,
                               audit_logger=audit, quarantine=q if mode == "quarantine" else None,
                               walk_threads=4, plan=plan)
            freed, n = res.bytes_freed, res.deleted
            report.scanned += res.scanned
            report.locked += res.skipped_locked
            report.locked_bytes += res.locked_bytes
            report.bytes_expected += res.bytes_expected
            report.locked_top = sorted(report.locked_top + res.locked_top, key=lambda x: -x["size"])[:20]
            try:
                lst = os.lstat(path)
                if statmod.S_ISDIR(lst.st_mode) and not is_reparse_point(lst):
                    os.rmdir(path)  # only succeeds if now empty and not swapped for a link
            except OSError:
                pass
        else:
            check_sandbox(path)
            parent = os.path.dirname(path)
            try:
                pst = os.lstat(parent)
                parent_id = (pst.st_dev, pst.st_ino) if pst.st_ino else None
            except OSError:
                parent_id = None
            in_use = open_file_index(prefixes=dir_prefixes([parent])) if IS_LINUX else None
            item = (path, size, not st.st_mode & statmod.S_IWRITE, st.st_dev, st.st_ino, parent_id, st.st_ctime_ns)
            status, _p, sz, detail = _remove_one(
                item, q if mode == "quarantine" else None, "policy",
                cutoff=now - age * 86400, in_use=in_use,
            )
            report.scanned += 1
            report.bytes_expected += size
            freed, n = (sz, 1) if status == "ok" else (0, 0)
            if status == "locked":
                report.locked += 1
                report.locked_bytes += size
                report.locked_top = sorted(
                    report.locked_top + [{"path": path, "size": size, "reason": detail}],
                    key=lambda x: -x["size"],
                )[:20]
            elif status == "ok" and audit:
                audit.log_delete("policy", path, sz, quarantined=(mode == "quarantine"))
        report.bytes_freed += freed
        report.files += n
        prop.status = "done" if n else "locked-all"
        prop.detail = f"{n} files, {freed} bytes"

    if audit:
        audit.flush()
    if store is not None and record and report.proposals:
        store.add_events([
            {
                "kind": "action" if p.status == "done" else "proposal",
                "message": f"{p.mode} {p.name}: {p.files} files, {p.bytes} bytes [{p.status}] {p.detail}".strip(),
                "family": p.name,
                "dry_run": dry_run,
                "data": {"mode": p.mode, "files": p.files, "bytes": p.bytes, "status": p.status,
                         "quarantine_run": report.quarantine_run},
            }
            for p in report.proposals
        ])
    return report
