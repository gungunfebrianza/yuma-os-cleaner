"""Is anyone still using a folder?

A folder counts as in use when a process has one of its newest files open (Restart Manager), or
runs with its working directory or a command-line argument inside it. The newest files are the
ones a running build, test or background task is still writing, so checking a few dozen of them
is enough and stays fast on folders with 100k files.
"""
import heapq
import re
import os
import stat as statmod
from dataclasses import dataclass, field

from yuma.cleaner import is_reparse_point
from yuma.owners import owners_map, owners_of, per_path_supported

NEWEST_CHECKED = 32


@dataclass
class FolderStats:
    bytes: int = 0
    files: int = 0
    newest: float = 0.0
    newest_files: list[str] = field(default_factory=list)
    parts: dict[str, int] = field(default_factory=dict)  # sub-path `depth` levels down -> bytes


def folder_stats(root: str, depth: int = 2, keep_newest: int = NEWEST_CHECKED) -> FolderStats:
    """One walk: size, file count, newest mtime, the newest files, and bytes per sub-path.
    Junctions and symlinks are not followed, but their own mtime still counts as activity."""
    fs = FolderStats()
    try:
        fs.newest = os.lstat(root).st_mtime
    except OSError:
        return fs
    heap: list[tuple[float, str]] = []
    # (folder, its path relative to root, the `parts` key of files directly inside it, or None when
    # the folder is shallower than `depth` and each file keys by its own relative path). The key is
    # worked out once per folder, not re-split for every file.
    stack: list[tuple[str, str, str | None]] = [(root, "", "(files)")]
    sep = os.sep
    while stack:
        path, rel, key = stack.pop()
        try:
            it = os.scandir(path)
        except OSError:
            continue
        with it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                fs.newest = max(fs.newest, st.st_mtime)
                if is_reparse_point(st):
                    continue
                if statmod.S_ISDIR(st.st_mode):
                    sub = rel + sep + entry.name if rel else entry.name
                    levels = sub.count(sep) + 1
                    sub_key = None if levels < depth else (sub if levels == depth else sep.join(sub.split(sep)[:depth]))
                    stack.append((entry.path, sub, sub_key))
                elif statmod.S_ISREG(st.st_mode):
                    fs.bytes += st.st_size
                    fs.files += 1
                    k = key if key is not None else rel + sep + entry.name
                    fs.parts[k] = fs.parts.get(k, 0) + st.st_size
                    if len(heap) < keep_newest:
                        heapq.heappush(heap, (st.st_mtime, entry.path))
                    elif st.st_mtime > heap[0][0]:
                        heapq.heapreplace(heap, (st.st_mtime, entry.path))
    fs.newest_files = [p for _m, p in sorted(heap, reverse=True)]
    return fs


@dataclass
class Proc:
    pid: int
    name: str
    cwd: str  # normalized, "" when unreadable
    args: list[str]  # normalized


_POSIX_DRIVE = re.compile(r"^/([a-zA-Z])(/|$)")


def _norm(p: str) -> str:
    """Comparable form; Git Bash's /c/Users/... becomes C:\\Users\\..."""
    if not p:
        return ""
    if os.name == "nt":
        p = _POSIX_DRIVE.sub(lambda m: m.group(1) + ":/", p)
    return os.path.normcase(os.path.normpath(p))


def processes(base: list | None = None) -> list[Proc]:
    """Every process with its working directory and arguments, as far as they can be read.
    base: a procs.list_procs() result from the same moment; its names and arguments are reused
    and only the working directories are read (one pass over the process table, not two)."""
    import psutil

    me = os.getpid()
    out = []
    if base is not None:
        for p in base:
            if p.pid == me:
                continue
            try:
                cwd = psutil.Process(p.pid).cwd()
            except (psutil.Error, OSError):
                cwd = ""
            args = [_norm(a) for a in (p.cmdline or [])[1:] if a and ("\\" in a or "/" in a)]
            out.append(Proc(p.pid, p.name or "?", _norm(cwd), args))
        return out
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        if p.info["pid"] == me:
            continue
        try:
            cwd = p.cwd()
        except (psutil.Error, OSError):
            cwd = ""
        args = [_norm(a) for a in (p.info["cmdline"] or [])[1:] if a and ("\\" in a or "/" in a)]
        out.append(Proc(p.info["pid"], p.info["name"] or "?", _norm(cwd), args))
    return out


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder + os.sep)


def users_of(folder: str, newest_files: list[str], procs: list[Proc] | None) -> list[str]:
    """"name(pid)" of processes using the folder (or file); empty when nobody does (or nobody can be seen)."""
    return users_many([(folder, newest_files)], procs)[0]


BATCH_FILES = 2048  # files per Restart Manager question
_real_owners_of = owners_of  # tests swap owners_of for a fake; the bisect path then still runs


def users_many(items: list[tuple[str, list[str]]], procs: list[Proc] | None) -> list[list[str]]:
    """users_of for many folders at once. One Restart Manager session costs tens of milliseconds
    whatever it is asked, so a batch of folders is asked together, and split in half only when
    someone holds one of its files: thousands of idle folders cost a handful of questions."""
    found: list[dict[int, str]] = [{} for _ in items]
    if procs and items:
        sep = os.sep
        folder_map: dict[str, list[int]] = {}
        depths: set[int] = set()
        for i, (folder, _files) in enumerate(items):
            f = _norm(folder)
            folder_map.setdefault(f, []).append(i)
            depths.add(f.count(sep))
        sorted_depths = sorted(depths)
        for p in procs:
            candidates = ([p.cwd] if p.cwd else []) + list(p.args)
            for cand in candidates:
                parts = cand.split(sep)
                nparts = len(parts)
                for d in sorted_depths:
                    if nparts <= d:
                        break
                    pref = sep.join(parts[: d + 1])
                    if not pref and cand.startswith(sep):
                        pref = sep
                    idxs = folder_map.get(pref)
                    if idxs:
                        for idx in idxs:
                            found[idx][p.pid] = p.name
    me = os.getpid()

    if per_path_supported() and owners_of is _real_owners_of:
        # Linux (/proc) and macOS (lsof -F pcn) say which path each process holds: one question
        # for every folder, instead of halving batches (k held folders cost k*log2(n) lsof runs).
        owner_of_file: dict[str, list[int]] = {}
        for i, (_folder, files) in enumerate(items):
            for f in files:
                owner_of_file.setdefault(f, []).append(i)
        if owner_of_file:
            for path, owners in owners_map(list(owner_of_file)).items():
                for i in owner_of_file.get(path, ()):
                    found[i].update((pid, name) for pid, name in owners if pid != me)
        return [[f"{name}({pid})" for pid, name in sorted(d.items())] for d in found]

    def ask(idx: list[int]) -> None:
        files = [f for i in idx for f in items[i][1]]
        if not files:
            return
        owners = [(pid, name) for pid, name in owners_of(files) if pid != me]
        if not owners:
            return
        if len(idx) == 1:
            found[idx[0]].update(owners)
            return
        ask(idx[:len(idx) // 2])
        ask(idx[len(idx) // 2:])

    batch: list[int] = []
    count = 0
    for i, (_folder, files) in enumerate(items):
        if batch and count + len(files) > BATCH_FILES:
            ask(batch)
            batch, count = [], 0
        batch.append(i)
        count += len(files)
    if batch:
        ask(batch)
    return [[f"{name}({pid})" for pid, name in sorted(d.items())] for d in found]
