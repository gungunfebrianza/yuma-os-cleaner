"""Is anyone still using a folder?

A folder counts as in use when a process has one of its newest files open (Restart Manager), or
runs with its working directory or a command-line argument inside it. The newest files are the
ones a running build, test or background task is still writing, so checking a few dozen of them
is enough and stays fast on folders with 100k files.
"""
import errno
import heapq
import re
import os
import stat as statmod
from dataclasses import dataclass, field

from yuma.cleaner import disk_size, is_reparse_point
from yuma.owners import owners_map, owners_of, per_path_supported

NEWEST_CHECKED = 32
GUARD_MAX = 16  # lock/DB files also checked for open handles, even if older than the newest files
PARTS_MAX_KEYS = 2048  # cap fs.parts dict so flat folders with 50k files never bloat RAM
_GUARD_NAMES = frozenset({"lock", ".lock", "parent.lock", "singletonlock", "lockfile"})
_GUARD_EXTS = frozenset({
    ".lock", ".lck", ".pid", ".db", ".sqlite", ".sqlite3", ".wal", ".shm", ".ldb",
})
_GUARD_SUFFIXES = ("-wal", "-shm", "-journal")


def _is_guard_file(name: str) -> bool:
    """True for lock, PID, and database files that a running app may hold open long after writing."""
    low = name.lower()
    if low in _GUARD_NAMES or low.endswith(_GUARD_SUFFIXES):
        return True
    dot = low.rfind(".")
    return dot >= 0 and low[dot:] in _GUARD_EXTS


def _scandir_stat(path: str) -> list:
    """[(name, path, lstat)] like macwalk.entries (entries that fail stat are skipped). OSError
    when the folder cannot be listed."""
    out = []
    with os.scandir(path) as it:
        for entry in it:
            try:
                out.append((entry.name, entry.path, entry.stat(follow_symlinks=False)))
            except OSError:
                continue
    return out


@dataclass
class FolderStats:
    bytes: int = 0
    files: int = 0
    newest: float = 0.0
    newest_files: list[str] = field(default_factory=list)
    parts: dict[str, int] = field(default_factory=dict)  # sub-path `depth` levels down -> bytes
    unreadable: bool = False  # root folder could not be opened/listed (e.g. Access Denied)
    unreadable_dirs: int = 0  # count of directories under root that failed with permission error


def _is_perm_error(e: OSError) -> bool:
    return (isinstance(e, PermissionError)
            or getattr(e, "errno", None) in (errno.EACCES, errno.EPERM)
            or getattr(e, "winerror", None) == 5)


def folder_stats(root: str, depth: int = 2, keep_newest: int = NEWEST_CHECKED,
                 *, track_parts: bool = True, dirs_out: list | None = None) -> FolderStats:
    """One walk: size (disk_size, hardlink-deduped), file count, newest mtime, the newest files,
    and optionally bytes per sub-path. Junctions and symlinks are not followed, but their own mtime
    still counts as activity.
    dirs_out: gets (path, st_ino, st_mtime_ns, st_ctime_ns) of every folder walked, root first, so a
    cache can tell later whether anything was added, removed or renamed anywhere inside (foldercache.py)."""
    fs = FolderStats()
    try:
        rst = os.lstat(root)
        fs.newest = rst.st_mtime
    except OSError as e:
        if _is_perm_error(e):
            fs.unreadable = True
            fs.unreadable_dirs = 1
        return fs
    if dirs_out is not None:
        dirs_out.append((root, rst.st_ino, rst.st_mtime_ns, rst.st_ctime_ns))
    heap: list[tuple[float, str]] = []
    guard_heap: list[tuple[float, str]] = []
    seen_inodes: set[tuple[int, int]] = set()
    # (folder, its path relative to root, the `parts` key of files directly inside it, or None when
    # the folder is shallower than `depth` and each file keys by its own relative path). The key is
    # worked out once per folder, not re-split for every file.
    stack: list[tuple[str, str, str | None]] = [(root, "", "(files)")]
    sep = os.sep
    parts_overflow = False
    from yuma.cleaner import _BULK, _bulk_entries

    while stack:
        path, rel, key = stack.pop()
        try:
            listing = _bulk_entries(path) if _BULK else _scandir_stat(path)
        except OSError as e:
            if _is_perm_error(e):
                fs.unreadable_dirs += 1
                if path == root:
                    fs.unreadable = True
            continue
        for entry_name, entry_path, st in listing:
            fs.newest = max(fs.newest, st.st_mtime)
            if is_reparse_point(st):
                continue
            if statmod.S_ISDIR(st.st_mode):
                if dirs_out is not None:
                    dirs_out.append((entry_path, st.st_ino, st.st_mtime_ns, st.st_ctime_ns))
                sub = rel + sep + entry_name if rel else entry_name
                if track_parts:
                    levels = sub.count(sep) + 1
                    sub_key = None if levels < depth else (sub if levels == depth else sep.join(sub.split(sep)[:depth]))
                else:
                    sub_key = None
                stack.append((entry_path, sub, sub_key))
            elif statmod.S_ISREG(st.st_mode):
                sz = disk_size(entry_path, st)
                if st.st_nlink > 1 and st.st_ino:
                    ik = (st.st_dev, st.st_ino)
                    if ik in seen_inodes:
                        sz = 0
                    else:
                        seen_inodes.add(ik)
                fs.bytes += sz
                fs.files += 1
                if track_parts:
                    k = key if key is not None else rel + sep + entry_name
                    if k in fs.parts:
                        fs.parts[k] += sz
                    elif len(fs.parts) < PARTS_MAX_KEYS:
                        fs.parts[k] = sz
                    else:
                        parts_overflow = True
                        fs.parts["(other)"] = fs.parts.get("(other)", 0) + sz
                if keep_newest > 0:
                    if len(heap) < keep_newest:
                        heapq.heappush(heap, (st.st_mtime, entry_path))
                    elif st.st_mtime > heap[0][0]:
                        heapq.heapreplace(heap, (st.st_mtime, entry_path))
                    if _is_guard_file(entry_name):
                        if len(guard_heap) < GUARD_MAX:
                            heapq.heappush(guard_heap, (st.st_mtime, entry_path))
                        elif st.st_mtime > guard_heap[0][0]:
                            heapq.heapreplace(guard_heap, (st.st_mtime, entry_path))
    if parts_overflow and len(fs.parts) > PARTS_MAX_KEYS:
        # keep top entries + "(other)"
        top = sorted(fs.parts.items(), key=lambda kv: -kv[1])[:PARTS_MAX_KEYS]
        fs.parts = dict(top)
    newest = [p for _m, p in sorted(heap, reverse=True)]
    if guard_heap:
        seen_newest = set(newest)
        for _m, p in sorted(guard_heap, reverse=True):
            if p not in seen_newest:
                seen_newest.add(p)
                newest.append(p)
    if fs.unreadable_dirs > 0 and fs.files == 0:
        fs.unreadable = True
    fs.newest_files = newest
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


def _arg_paths(cmdline: list[str] | None) -> list[str]:
    """Extract normalized path candidates from argv, including --flag=/path/to/x forms."""
    out: list[str] = []
    for a in (cmdline or [])[1:]:
        if not a or ("\\" not in a and "/" not in a):
            continue
        if a.startswith("-") and "=" in a:
            val = a.split("=", 1)[1].strip("\"'")
            if val and ("\\" in val or "/" in val):
                out.append(_norm(val))
                continue
        out.append(_norm(a.strip("\"'")))
    return out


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
            cwd = ""
            try:
                ps = psutil.Process(p.pid)
                if not p.create_time or abs(ps.create_time() - p.create_time) < 0.5:
                    cwd = ps.cwd()
            except (psutil.Error, OSError):
                cwd = ""
            out.append(Proc(p.pid, p.name or "?", _norm(cwd), _arg_paths(p.cmdline)))
        return out
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        if p.info["pid"] == me:
            continue
        try:
            cwd = p.cwd()
        except (psutil.Error, OSError):
            cwd = ""
        out.append(Proc(p.info["pid"], p.info["name"] or "?", _norm(cwd), _arg_paths(p.info["cmdline"])))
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
            for path, owners in owners_map(list(owner_of_file), fail_closed=True).items():
                for i in owner_of_file.get(path, ()):
                    found[i].update((pid, name) for pid, name in owners if pid != me)
        return [[f"{name}({pid})" for pid, name in sorted(d.items())] for d in found]

    def ask(idx: list[int]) -> None:
        files = [f for i in idx for f in items[i][1]]
        if not files:
            return
        owners = [(pid, name) for pid, name in (owners_of(files, fail_closed=True) if owners_of is _real_owners_of else owners_of(files)) if pid != me]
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
