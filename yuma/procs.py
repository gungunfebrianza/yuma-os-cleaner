"""Processes that hold temp entries, and orphan detection.

An entry is "held" when a process has its path in an argument (e.g. --user-data-dir=...).
A group of processes is an orphan when every root of the group (a process whose parent is not
in the group) has a dead parent. PID reuse is handled: a parent that started after its child is
not that child's parent.
"""
import os
import re
import sys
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
    reparented: bool = False  # adopted by init / a subreaper: maybe an orphan, maybe a desktop app


ADOPTER_NAMES = frozenset({"systemd", "init", "launchd"})


def _adopters(procs: list[ProcInfo]) -> set[int]:
    """pids that adopt orphans: pid 1 and the per-user service managers (subreapers)."""
    return {p.pid for p in procs if p.pid == 1 or p.name in ADOPTER_NAMES}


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


_SEP = "\\" if os.name == "nt" else "/"


def held_key(p: str) -> str:
    """Comparable form of a path for held-entry matching: backslashes and lower case on Windows,
    exact on macOS and Linux (the key is also used as the entry's real path, e.g. by `reap`).
    Callers look entries up with this same function."""
    if os.name == "nt":
        return os.path.normcase(p.replace("/", "\\")).rstrip("\\")
    return p.rstrip("/") or "/"


_norm = held_key  # old name


def _root_aliases(roots: list[str]) -> list[tuple[str, str]]:
    """(spelling to look for, canonical root) for each root. A process may name the temp folder
    the way its environment spells it while yuma lists it resolved: /var/folders/... versus
    /private/var/folders/... on macOS, an 8.3 short name or a junction on Windows."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for root in roots:
        canon = held_key(root)
        spellings = {root}
        try:
            real = os.path.realpath(root)
            spellings.add(real)
            # the way this session's environment spells the temp folder (what child processes inherit)
            for var in ("TEMP", "TMP", "TMPDIR"):
                v = os.environ.get(var)
                if v and os.path.realpath(v) == real:
                    spellings.add(v)
        except (OSError, ValueError):
            pass
        for sp in list(spellings):
            if sys.platform == "darwin" and sp.startswith("/private/"):
                spellings.add(sp[len("/private"):])
        for sp in spellings:
            k = held_key(sp)
            if k and (k, canon) not in seen:
                seen.add((k, canon))
                out.append((k, canon))
    # longest spelling first, so /private/var/... wins over /var/... when both match
    out.sort(key=lambda kc: -len(kc[0]))
    return out


def _entry_in_key(a: str, aliases: list[tuple[str, str]]) -> str | None:
    for spelled, canon in aliases:
        i = a.find(spelled + _SEP)
        if i < 0:
            continue
        rest = a[i + len(spelled) + 1:]
        first = rest.split(_SEP, 1)[0].strip("\"'")
        if first:
            return canon + _SEP + first
    return None


def entry_in_arg(arg: str, roots: list[str]) -> str | None:
    """held_key of the top-level temp entry that `arg` points into, else None."""
    return _entry_in_key(held_key(arg), _root_aliases(roots))


def held_entries(procs: list[ProcInfo], roots: list[str]) -> dict[str, list[ProcInfo]]:
    """held_key(entry path) -> processes whose arguments point into it."""
    aliases = _root_aliases(roots)
    held: dict[str, list[ProcInfo]] = {}
    for p in procs:
        seen = set()
        for arg in p.cmdline:
            e = _entry_in_key(held_key(arg), aliases)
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
                 grace_s: float = 0.0, reparented: bool = False) -> list[Orphan]:
    """reparented: also count a group whose roots' parent is pid 1 or a service manager (Linux and
    macOS hand orphans there, but also start desktop apps there). Those come back marked."""
    now = now if now is not None else time.time()
    by_pid = {p.pid: p for p in procs}
    adopters = _adopters(procs) if reparented else set()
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

        adopted = False
        if not all(parent_dead(p) for p in group_roots):
            if not (adopters and all(parent_dead(p) or p.ppid in adopters for p in group_roots)):
                continue
            adopted = True
        age = now - min(p.create_time for p in group)
        if age < grace_s:
            continue
        orphans.append(Orphan(entry_path=entry, name=os.path.basename(entry), procs=group, age_s=age,
                              reparented=adopted))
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
