"""Processes that hold temp entries, and orphan detection.

An entry is "held" when a process has its path in an argument (e.g. --user-data-dir=...).
A group of processes is an orphan when every root of the group (a process whose parent is not
in the group) has a dead parent. PID reuse is handled: a parent that started after its child is
not that child's parent.
"""
import os
import re
import time
from dataclasses import dataclass, field


@dataclass
class ProcInfo:
    pid: int
    ppid: int
    create_time: float
    name: str = ""
    cmdline: list[str] = field(default_factory=list)


@dataclass
class Orphan:
    entry_path: str
    name: str
    procs: list[ProcInfo]
    age_s: float
    cpu_percent: float = 0.0


def list_procs() -> list[ProcInfo]:
    import psutil

    out = []
    for p in psutil.process_iter(["pid", "ppid", "create_time", "name", "cmdline"]):
        i = p.info
        try:
            out.append(ProcInfo(i["pid"], i["ppid"] or 0, i["create_time"] or 0.0, i["name"] or "",
                                list(i["cmdline"] or [])))
        except (KeyError, TypeError):
            continue
    return out


def _norm(p: str) -> str:
    return os.path.normcase(p.replace("/", "\\")).rstrip("\\")


def entry_in_arg(arg: str, roots: list[str]) -> str | None:
    """Full path of the top-level temp entry that `arg` points into, else None."""
    a = _norm(arg)
    for root in roots:
        r = _norm(root)
        i = a.find(r + "\\")
        if i < 0:
            continue
        rest = a[i + len(r) + 1:]
        first = rest.split("\\", 1)[0].strip("\"'")
        if first:
            return r + "\\" + first
    return None


def held_entries(procs: list[ProcInfo], roots: list[str]) -> dict[str, list[ProcInfo]]:
    """normalized entry path -> processes whose arguments point into it."""
    held: dict[str, list[ProcInfo]] = {}
    for p in procs:
        seen = set()
        for arg in p.cmdline:
            e = entry_in_arg(arg, roots)
            if e and e not in seen:
                seen.add(e)
                held.setdefault(e, []).append(p)
    return held


def _descendants(seed: list[ProcInfo], procs: list[ProcInfo]) -> list[ProcInfo]:
    by_parent: dict[int, list[ProcInfo]] = {}
    for p in procs:
        by_parent.setdefault(p.ppid, []).append(p)
    group = {p.pid: p for p in seed}
    queue = list(seed)
    while queue:
        cur = queue.pop()
        for child in by_parent.get(cur.pid, []):
            if child.pid not in group and child.create_time >= cur.create_time:
                group[child.pid] = child
                queue.append(child)
    return list(group.values())


def find_orphans(procs: list[ProcInfo], roots: list[str], now: float | None = None,
                 grace_s: float = 0.0) -> list[Orphan]:
    now = now if now is not None else time.time()
    by_pid = {p.pid: p for p in procs}
    orphans = []
    for entry, holders in held_entries(procs, roots).items():
        group = _descendants(holders, procs)
        pids = {p.pid for p in group}
        group_roots = [p for p in group if p.ppid not in pids]
        if not group_roots:
            continue

        def parent_dead(p: ProcInfo) -> bool:
            parent = by_pid.get(p.ppid)
            return parent is None or parent.create_time > p.create_time

        if not all(parent_dead(p) for p in group_roots):
            continue
        age = now - min(p.create_time for p in group)
        if age < grace_s:
            continue
        orphans.append(Orphan(entry_path=entry, name=os.path.basename(entry), procs=group, age_s=age))
    return orphans


def group_cpu(procs: list[ProcInfo], sample_s: float = 1.0) -> float:
    """Summed CPU percent of the group over a short sample. Busy orphans are left alone."""
    import psutil

    live = []
    for p in procs:
        try:
            ps = psutil.Process(p.pid)
            if abs(ps.create_time() - p.create_time) < 1.0:
                ps.cpu_percent(None)
                live.append(ps)
        except psutil.Error:
            continue
    time.sleep(sample_s)
    total = 0.0
    for ps in live:
        try:
            total += ps.cpu_percent(None)
        except psutil.Error:
            continue
    return total


def kill_group(procs: list[ProcInfo], wait_s: float = 3.0) -> int:
    """Terminate, then kill what is left. A PID is only touched if its start time still matches."""
    import psutil

    targets = []
    for p in procs:
        try:
            ps = psutil.Process(p.pid)
            if abs(ps.create_time() - p.create_time) < 1.0:
                targets.append(ps)
        except psutil.Error:
            continue
    for ps in targets:
        try:
            ps.terminate()
        except psutil.Error:
            pass
    _gone, alive = psutil.wait_procs(targets, timeout=wait_s)
    for ps in alive:
        try:
            ps.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(alive, timeout=wait_s)
    return len(targets)


_LEADING = re.compile(r"^[\s\"']+")


def describe(p: ProcInfo, limit: int = 140) -> str:
    cmd = _LEADING.sub("", " ".join(p.cmdline))
    return f"{p.pid} {p.name}: {cmd[:limit]}"
