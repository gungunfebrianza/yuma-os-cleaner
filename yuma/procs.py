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


def list_procs(*, stop=None) -> list[ProcInfo]:
    import psutil

    out = []
    for p in psutil.process_iter(["pid", "ppid", "create_time", "name", "cmdline"]):
        if stop is not None and stop.is_set():
            return []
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


_ARG_BOUNDARY = frozenset({"=", ":", '"', "'", " ", "\t", ",", ";"})


def _entry_in_key(a: str, aliases: list[tuple[str, str]]) -> str | None:
    for spelled, canon in aliases:
        needle = spelled + _SEP
        start = 0
        while True:
            i = a.find(needle, start)
            if i < 0:
                break
            # Require path boundary before spelled root so /home/user/tmp/x never matches /tmp/
            if i == 0 or a[i - 1] in _ARG_BOUNDARY:
                rest = a[i + len(spelled) + 1:]
                first = rest.split(_SEP, 1)[0].strip("\"'")
                if first:
                    return canon + _SEP + first
            start = i + 1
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


def _descendants(seed: list[ProcInfo], procs: list[ProcInfo],
                 by_parent: dict[int, list[ProcInfo]] | None = None) -> list[ProcInfo]:
    if by_parent is None:
        by_parent = {}
        for p in procs:
            by_parent.setdefault(p.ppid, []).append(p)
    group = {p.pid: p for p in seed}
    queue = list(seed)
    while queue:
        cur = queue.pop()
        for child in by_parent.get(cur.pid, []):
            if child.pid not in group and (not cur.create_time or not child.create_time
                                           or child.create_time >= cur.create_time):
                group[child.pid] = child
                queue.append(child)
    return list(group.values())


def find_orphans(procs: list[ProcInfo], roots: list[str], now: float | None = None,
                 grace_s: float = 0.0, reparented: bool = False) -> list[Orphan]:
    """reparented: also count a group whose roots' parent is pid 1 or a service manager (Linux and
    macOS hand orphans there, but also start desktop apps there). Those come back marked."""
    now = now if now is not None else time.time()
    by_pid = {p.pid: p for p in procs}
    by_parent: dict[int, list[ProcInfo]] = {}
    for p in procs:
        by_parent.setdefault(p.ppid, []).append(p)
    adopters = _adopters(procs) if reparented else set()
    orphans = []
    for entry, holders in held_entries(procs, roots).items():
        group = _descendants(holders, procs, by_parent)
        pids = {p.pid for p in group}
        group_roots = [p for p in group if p.ppid not in pids]
        if not group_roots:
            continue
        # Guard against inaccessible processes whose create_time fell back to 0.0: never treat
        # unknown creation times as ancient orphans or falsely assume parent PID reuse.
        if any(p.create_time <= 0.0 for p in group_roots):
            continue

        def parent_dead(p: ProcInfo) -> bool:
            parent = by_pid.get(p.ppid)
            if parent is None:
                return True
            return parent.create_time > 0.0 and parent.create_time > p.create_time

        adopted = False
        if not all(parent_dead(p) for p in group_roots):
            if not (adopters and all(parent_dead(p) or p.ppid in adopters for p in group_roots)):
                continue
            adopted = True
        known_times = [p.create_time for p in group if p.create_time > 0.0]
        if not known_times:
            continue
        age = now - min(known_times)
        if age < grace_s:
            continue
        orphans.append(Orphan(entry_path=entry, name=os.path.basename(entry), procs=group, age_s=age,
                              reparented=adopted))
    return orphans


def groups_cpu(groups: list[list[ProcInfo]], sample_s: float = 1.0) -> list[float]:
    """Measure summed CPU percent for many process groups in ONE shared sleep window."""
    import psutil

    if not groups:
        return []
    live_by_group: list[list] = []
    any_live = False
    for procs in groups:
        live = []
        for p in procs:
            try:
                ps = psutil.Process(p.pid)
                if p.create_time > 0.0 and abs(ps.create_time() - p.create_time) < 0.5:
                    ps.cpu_percent(None)
                    live.append(ps)
                    any_live = True
            except psutil.Error:
                continue
        live_by_group.append(live)
    if any_live and sample_s > 0:
        time.sleep(sample_s)
    totals: list[float] = []
    for live in live_by_group:
        total = 0.0
        for ps in live:
            try:
                total += ps.cpu_percent(None)
            except psutil.Error:
                continue
        totals.append(total)
    return totals


def group_cpu(procs: list[ProcInfo], sample_s: float = 1.0) -> float:
    """Summed CPU percent of the group over a short sample. Busy orphans are left alone."""
    return groups_cpu([procs], sample_s=sample_s)[0]


def kill_group(procs: list[ProcInfo], wait_s: float = 3.0) -> int:
    """Terminate, then kill what is left. A PID is only touched if its start time still matches.
    Returns the number of processes confirmed terminated (not merely targeted)."""
    import psutil

    targets: list[tuple[psutil.Process, float]] = []
    for p in procs:
        if p.create_time <= 0.0:
            continue
        try:
            ps = psutil.Process(p.pid)
            if abs(ps.create_time() - p.create_time) < 0.5:
                targets.append((ps, p.create_time))
        except psutil.Error:
            continue
    if not targets:
        return 0
    # Terminate parents before children or in deterministic PID order; re-verify create_time right
    # before signaling to narrow PID reuse races.
    signaled: list[psutil.Process] = []
    for ps, ct in targets:
        try:
            if abs(ps.create_time() - ct) < 0.5:
                ps.terminate()
                signaled.append(ps)
        except psutil.NoSuchProcess:
            signaled.append(ps)
        except psutil.Error:
            pass
    gone, alive = psutil.wait_procs(signaled, timeout=wait_s)
    killed_count = len(gone)
    still: list[psutil.Process] = []
    ct_map = {ps.pid: ct for ps, ct in targets}
    for ps in alive:
        try:
            if abs(ps.create_time() - ct_map.get(ps.pid, 0.0)) < 0.5:
                ps.kill()
                still.append(ps)
        except psutil.NoSuchProcess:
            killed_count += 1
        except psutil.Error:
            pass
    if still:
        gone2, _alive2 = psutil.wait_procs(still, timeout=wait_s)
        killed_count += len(gone2)
    return killed_count


_LEADING = re.compile(r"^[\s\"']+")


def describe(p: ProcInfo, limit: int = 140) -> str:
    cmd = _LEADING.sub("", " ".join(p.cmdline))
    return f"{p.pid} {p.name}: {cmd[:limit]}"
