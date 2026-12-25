"""Safe file scanning and deletion for a Target. Dry-run by default."""
import errno
from array import array
import fnmatch
import glob
import heapq
import os
import queue
import re
import shutil
import stat as statmod
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from yuma._win32 import compressed_file_size
from yuma.audit import AuditLogger
from yuma.owners import FAILED_SCAN, clean_in_use_index, dir_prefixes
from yuma.platforms import io_threads
from yuma.paths import check_sandbox, expand_path
from yuma.quarantine import Quarantine
from yuma.targets import Target

FILE_ATTRIBUTE_SPARSE_FILE = 0x200
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_ATTRIBUTE_COMPRESSED = 0x800
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32

# Never touched, on top of user excludes. Live app session dirs living in temp:
# %TEMP%\claude on Windows, <tmp>/claude-<uid> on macOS and Linux.
DEFAULT_EXCLUDES = ["claude", "claude-[0-9]*", ".yuma-quarantine"]

LOCKED_KEEP = 20  # biggest locked files remembered per target
PLAN_MAX_ITEMS = 1_000_000  # a CleanPlan holds at most this many paths (~110 B each, PlanItems) before re-walking
CHUNK = 2000  # files handled per parallel batch
PROGRESS_EVERY = 1000


class PlanItems:
    """CleanPlan.items, kept compact: a plain list of 7-tuples costs about 390 B a file (1M files:
    370 MB while the prompt waits). Here each folder is stored once and each file is its name plus
    numbers in typed arrays, about 110 B. Iterating yields the same tuples the walk produced. An item
    the arrays cannot hold (a 128-bit file id, a path that does not split back) is kept as is."""

    __slots__ = ("_dirs", "_dir_ix", "_names", "_dir", "_size", "_dev", "_ino", "_ctime", "_ro",
                 "_mtime", "_lsize", "_ext", "_loose")

    def __init__(self, items=()):
        self.clear()
        for it in items:
            self.append(it)

    def clear(self) -> None:
        self._dirs: list[tuple] = []  # (folder, parent_id)
        self._dir_ix: dict[tuple, int] = {}
        self._names: list[str] = []
        self._dir = array("q")
        self._size = array("q")
        self._dev = array("Q")
        self._ino = array("Q")
        self._ctime = array("q")
        self._ro = array("b")
        # Allocated lazily when a 9-tuple (with st_mtime_ns, st_size) is stored so 7-tuples pay 0 bytes.
        self._mtime: array | None = None
        self._lsize: array | None = None
        self._ext: array | None = None
        self._loose: dict[int, tuple] = {}

    def _ensure_ext(self) -> None:
        if self._ext is None:
            n = len(self._names)
            self._mtime = array("q", [0] * n)
            self._lsize = array("q", [0] * n)
            self._ext = array("b", [0] * n)

    def append(self, item: tuple, _u64=1 << 64, _i63=1 << 63, _split=os.path.split, _join=os.path.join) -> None:
        if len(item) in (7, 9):
            path, size, ro, dev, ino, parent_id, ctime = item[:7]
            has_ext = len(item) == 9
            mtime, lsize = (item[7], item[8]) if has_ext else (0, 0)
            folder, name = _split(path)
            if (name and type(size) is int and type(dev) is int and type(ino) is int and type(ctime) is int
                    and type(mtime) is int and type(lsize) is int
                    and 0 <= dev < _u64 and 0 <= ino < _u64 and -_i63 <= size < _i63 and -_i63 <= ctime < _i63
                    and -_i63 <= mtime < _i63 and -_i63 <= lsize < _i63
                    and _join(folder, name) == path):
                if has_ext:
                    self._ensure_ext()
                key = (folder, parent_id)
                d = self._dir_ix.get(key)
                if d is None:
                    d = self._dir_ix[key] = len(self._dirs)
                    self._dirs.append(key)
                self._names.append(name)
                self._dir.append(d)
                self._size.append(size)
                self._dev.append(dev)
                self._ino.append(ino)
                self._ctime.append(ctime)
                self._ro.append(1 if ro else 0)
                if self._ext is not None:
                    self._mtime.append(mtime)
                    self._lsize.append(lsize)
                    self._ext.append(1 if has_ext else 0)
                return
        self._loose[len(self._names)] = tuple(item)
        self._names.append("")
        for arr in (self._dir, self._size, self._dev, self._ino, self._ctime, self._ro):
            arr.append(0)
        if self._ext is not None:
            self._mtime.append(0)
            self._lsize.append(0)
            self._ext.append(0)

    def __len__(self) -> int:
        return len(self._names)

    def __iter__(self):
        join, dirs, loose, ext = os.path.join, self._dirs, self._loose, self._ext
        mtimes, lsizes = self._mtime, self._lsize
        for i, name in enumerate(self._names):
            if loose and i in loose:
                yield loose[i]
                continue
            folder, parent_id = dirs[self._dir[i]]
            if ext is not None and ext[i]:
                yield (join(folder, name), self._size[i], bool(self._ro[i]), self._dev[i], self._ino[i], parent_id,
                       self._ctime[i], mtimes[i], lsizes[i])
            else:
                yield (join(folder, name), self._size[i], bool(self._ro[i]), self._dev[i], self._ino[i], parent_id,
                       self._ctime[i])

    def __eq__(self, other) -> bool:
        if isinstance(other, (list, tuple, PlanItems)):
            return list(self) == list(other)
        return NotImplemented

    __hash__ = None  # mutable


@dataclass
class CleanPlan:
    """Reusable candidate list collected during a dry-run preview so --execute avoids re-walking.
    items: (path, size, readonly, st_dev, st_ino, parent_id, st_ctime_ns). The identities let the delete step
    refuse a file or folder that was swapped (e.g. for a junction) while the prompt waited.
    Past PLAN_MAX_ITEMS the list is dropped (overflow) and --execute walks again: a plan of
    millions of paths would cost gigabytes of memory while the prompt waits."""
    items: PlanItems = field(default_factory=PlanItems)
    overflow: bool = False
    dirs: list[tuple[str, float]] = field(default_factory=list)
    roots: list[str] = field(default_factory=list)
    scanned: int = 0
    skipped_age: int = 0
    skipped_excluded: int = 0
    skipped_links: int = 0
    cutoff: float = 0.0


@dataclass
class CleanResult:
    target: str
    scanned: int = 0
    deleted: int = 0
    skipped_locked: int = 0
    skipped_age: int = 0
    skipped_excluded: int = 0
    skipped_links: int = 0
    vanished: int = 0  # listed by the walk, gone before we could remove it
    pruned_dirs: int = 0
    bytes_expected: int = 0  # size of every file that passed the age filter
    bytes_freed: int = 0  # size of files actually removed (or would be, in a dry-run)
    locked_bytes: int = 0
    vanished_bytes: int = 0
    error_bytes: int = 0
    quarantined: bool = False
    rewalked: bool = False  # the preview was too big to keep: --execute walked again (counts may differ)
    duration_s: float = 0.0
    roots: list[str] = field(default_factory=list)
    # biggest files that could not be removed: {"path", "size", "reason"}
    locked_top: list[dict] = field(default_factory=list)
    # top-level subfolder (relative to its root) -> {"count", "bytes", "oldest", "newest"}
    breakdown: dict[str, dict] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    error_count: int = 0
    skipped_age_bytes: int = 0
    skipped_age_nearest: float = 0.0  # oldest skipped-by-age file's mtime (closest to becoming eligible)
    _locked_heap: list = field(default_factory=list, repr=False)

    @property
    def gap_bytes(self) -> int:
        """Bytes that passed the age filter but were not freed."""
        return self.bytes_expected - self.bytes_freed


MAX_ERRORS = 500
MAX_DIRS_TRACKED = 500_000


def is_reparse_point(st: os.stat_result) -> bool:
    """Symlink or Windows junction/mount point: never followed."""
    if statmod.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def is_cloud_placeholder(st: os.stat_result) -> bool:
    """True for OneDrive / cloud-only placeholder files that occupy 0 bytes locally."""
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE))


SPARSE_MIN = 64 * 1024  # smaller files keep their logical size (some file systems keep tiny files inline, 0 blocks)


def disk_size(path: str, st: os.stat_result) -> int:
    """Actual local disk space a file occupies: 0 for cloud placeholders, allocated size for
    sparse/compressed NTFS files, logical st_size for ordinary files (zero extra syscalls).
    On macOS and Linux a sparse or transparently compressed file (a VM disk image, Docker.raw)
    counts what it holds on disk, st_blocks x 512, not the size it claims."""
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE):
        return 0
    if attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED):
        csize = compressed_file_size(path)
        if csize is not None:
            return csize
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None and st.st_size > SPARSE_MIN and blocks * 512 < st.st_size:
        return blocks * 512
    return st.st_size


def tree_stats(root: str, *, deduplicate_hardlinks: bool = False) -> tuple[int, int, float]:
    """(bytes, files, newest mtime) of a folder, its sub-folders included. Junctions and
    symlinks are not followed, but their own mtime still counts as activity."""
    total = files = 0
    seen_inodes: set[tuple[int, int]] | None = set() if deduplicate_hardlinks else None
    try:
        newest = os.lstat(root).st_mtime
    except OSError:
        return 0, 0, 0.0
    stack = [root]
    while stack:
        try:
            it = os.scandir(stack.pop())
        except OSError:
            continue
        with it:
            for entry in it:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                newest = max(newest, st.st_mtime)
                if is_reparse_point(st):
                    continue
                if statmod.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
                elif statmod.S_ISREG(st.st_mode):
                    files += 1
                    if seen_inodes is not None and st.st_nlink > 1 and st.st_ino:
                        key = (st.st_dev, st.st_ino)
                        if key in seen_inodes:
                            continue
                        seen_inodes.add(key)
                    total += disk_size(entry.path, st)
    return total, files, newest


_GLOB_CHARS = frozenset("*?[")


class Matcher:
    """Exclude globs, compiled once. A pattern without a path separator matches a single file/folder
    name; one with a separator matches the path relative to the scan root. Case-insensitive.
    Plain names (no * ? [) go into sets, so thousands of literal excludes (rescue passes every stale
    folder and build path) cost one hash lookup, not a regex alternation scan. Because the walk
    prunes excluded folders, matching an entry's own name or relative path is enough."""

    def __init__(self, patterns: list[str]):
        self.names: list[str] = []
        self.paths: list[str] = []
        root_literals: list[str] = []
        for pat in patterns:
            p = pat.replace("/", "\\").lower().rstrip("\\")
            if not p:
                continue
            if p.startswith("\\") and "\\" not in p[1:]:
                # Leading backslash: exact literal top-level entry under root (never matches nested
                # subfolders and never interprets glob characters like `[` in folder names).
                if p[1:]:
                    root_literals.append(p[1:])
                continue
            (self.paths if "\\" in p else self.names).append(p)
        name_globs = [p for p in self.names if _GLOB_CHARS.intersection(p)]
        path_globs = [p for p in self.paths if _GLOB_CHARS.intersection(p)]
        self._root_set = frozenset(root_literals)
        self._name_set = frozenset(p for p in self.names if not _GLOB_CHARS.intersection(p))
        self._path_set = frozenset(p for p in self.paths if not _GLOB_CHARS.intersection(p))
        self._name_re = re.compile("|".join(fnmatch.translate(p) for p in name_globs)) if name_globs else None
        self._path_re = re.compile("|".join(fnmatch.translate(p) for p in path_globs)) if path_globs else None
        self.active = bool(self._root_set or self._name_set or self._path_set or self._name_re or self._path_re)

    def match(self, rel: str, name: str) -> bool:
        if not self.active:
            return False
        lname = name.lower()
        if lname in self._name_set:
            return True
        if self._name_re is not None and self._name_re.match(lname):
            return True
        if self._root_set or self._path_set or self._path_re is not None:
            lrel = rel.lower()
            if lrel in self._root_set or lrel in self._path_set:
                return True
            if self._path_re is not None and self._path_re.match(lrel):
                return True
        return False


def is_excluded(rel_path: str, patterns: list[str]) -> bool:
    """True if any component of rel_path (or a leading path prefix) matches. Convenience
    wrapper over Matcher for callers that hold a whole path."""
    m = Matcher(patterns)
    parts = rel_path.replace("/", "\\").split("\\")
    return any(m.match("\\".join(parts[: i + 1]), part) for i, part in enumerate(parts))


class _WalkStats:
    """Counters shared by the walk threads, plus walk-wide settings.
    owner_uid: when set (POSIX), entries owned by another user are left alone (shared /tmp)."""

    def __init__(self, owner_uid: int | None = None):
        self.skipped_links = 0
        self.skipped_excluded = 0
        self.owner_uid = owner_uid
        self._lock = threading.Lock()

    def add(self, links: int = 0, excluded: int = 0) -> None:
        with self._lock:
            self.skipped_links += links
            self.skipped_excluded += excluded


# Identity of a directory: (st_dev, st_ino) on POSIX, None on Windows (scandir does not fill
# st_ino there; the delete step checks the folder chain with realpath instead).
DirId = tuple[int, int] | None


def _dir_id(st: os.stat_result) -> DirId:
    return (st.st_dev, st.st_ino) if os.name != "nt" else None


def _scan_dir(current: str, rel_prefix: str, matcher: Matcher, ws: _WalkStats, dir_id: DirId = None):
    """List one directory. Returns (files, subdirs): files are (path, rel, lstat, parent_id),
    subdirs are (path, rel, mtime, id). Reparse points, excluded names and (with ws.owner_uid)
    other users' entries are dropped."""
    files, subdirs = [], []
    links = excluded = 0
    has_rules = matcher.active
    uid = ws.owner_uid
    if _BULK:
        try:
            listing = _bulk_entries(current)
        except OSError:
            return files, subdirs
        for name, path, st in listing:
            rel = rel_prefix + "\\" + name if rel_prefix else name
            if has_rules and matcher.match(rel, name):
                excluded += 1
                continue
            if is_reparse_point(st):
                links += 1
                continue
            if uid is not None and st.st_uid != uid:
                excluded += 1
                continue
            if statmod.S_ISDIR(st.st_mode):
                subdirs.append((path, rel, st.st_mtime, _dir_id(st)))
            elif statmod.S_ISREG(st.st_mode):
                files.append((path, rel, st, dir_id))
        if links or excluded:
            ws.add(links, excluded)
        return files, subdirs
    try:
        it = os.scandir(current)
    except OSError:
        return files, subdirs
    with it:
        for entry in it:
            name = entry.name
            rel = rel_prefix + "\\" + name if rel_prefix else name
            if has_rules and matcher.match(rel, name):
                excluded += 1
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if is_reparse_point(st):
                links += 1
                continue
            if uid is not None and st.st_uid != uid:
                excluded += 1
                continue
            if statmod.S_ISDIR(st.st_mode):
                subdirs.append((entry.path, rel, st.st_mtime, _dir_id(st)))
            elif statmod.S_ISREG(st.st_mode):
                files.append((entry.path, rel, st, dir_id))
    if links or excluded:
        ws.add(links, excluded)
    return files, subdirs


def _bulk_on() -> bool:
    from yuma import macwalk

    return macwalk.available()


def _bulk_entries(path: str):
    from yuma import macwalk

    return macwalk.entries(path)


# macOS: list folders with getattrlistbulk (one call for many entries, see macwalk.py)
_BULK = sys.platform == "darwin" and _bulk_on()


def _walk(root: str, matcher: Matcher, ws: _WalkStats, dirs_out: list | None, threads: int = 1):
    """Yield (path, rel_path, lstat) for files under root. Never descends into or yields
    reparse points, so every yielded path is physically inside root. On Windows the stat
    comes from the directory listing itself, so there is no per-file syscall.
    Visited sub-directories are appended to dirs_out (when provided) as (path, mtime_at_walk, id).
    threads > 1 lists directories in parallel (directory listing is I/O bound); file order
    is then unspecified."""
    try:
        rid = _dir_id(os.lstat(root))
    except OSError:
        return
    for path, rel, st, _pid in _walk_roots([(root, rid)], matcher, ws, dirs_out, threads):
        yield path, rel, st


def _walk_roots(roots: list[tuple[str, DirId]], matcher: Matcher, ws: _WalkStats, dirs_out: list | None,
                threads: int = 1):
    """Yield (path, rel, lstat, parent_id) for every file under every root. One walk for all of
    them: thousands of small roots (stale folders, sessions) share one thread pool instead of
    starting and joining one per root."""
    if not roots:
        return
    threads = io_threads(threads)
    if threads <= 1:
        stack = [(r, "", rid) for r, rid in reversed(roots)]
        while stack:
            current, rel_prefix, did = stack.pop()
            try:
                files, subdirs = _scan_dir(current, rel_prefix, matcher, ws, did)
            except Exception:  # noqa: BLE001 - same as the threaded walk: skip the folder, keep going
                continue
            for path, rel, mtime, sid in subdirs:
                stack.append((path, rel, sid))
                if dirs_out is not None:
                    dirs_out.append((path, mtime, sid))
            yield from files
        return
    yield from _walk_threaded(roots, matcher, ws, dirs_out, threads)


def _walk_threaded(roots: list[tuple[str, DirId]], matcher: Matcher, ws: _WalkStats, dirs_out: list | None,
                   threads: int):
    # Use LifoQueue (DFS) instead of FIFO Queue (BFS) so queued directory paths stay O(depth) not O(breadth).
    work: queue.LifoQueue = queue.LifoQueue()
    out: queue.Queue = queue.Queue(maxsize=256)  # one item per listed directory, not per file
    stop = threading.Event()
    done = object()
    lock = threading.Lock()
    pending = [len(roots)]  # directories queued or being listed
    for r, rid in roots:
        work.put((r, "", rid))

    def put_out(item) -> bool:
        while not stop.is_set():
            try:
                out.put(item, timeout=0.05)
                return True
            except queue.Full:
                continue
        return False

    def worker():
        while not stop.is_set():
            item = work.get()
            if item is None:
                return
            finished = False
            ok = True
            try:
                current, rel_prefix, did = item
                files, subdirs = _scan_dir(current, rel_prefix, matcher, ws, did)
                with lock:
                    pending[0] += len(subdirs)
                    if not stop.is_set() and dirs_out is not None and subdirs and len(dirs_out) < MAX_DIRS_TRACKED:
                        dirs_out.extend((path, mtime, sid) for path, _rel, mtime, sid in subdirs)
                for path, rel, _mtime, sid in subdirs:
                    work.put((path, rel, sid))
                if files:
                    ok = put_out(files)
            except Exception:  # noqa: BLE001 - one bad directory must not end (or hang) the walk
                pass
            finally:
                # Always settle the count, even if listing raised: a lost decrement would leave
                # the consumer waiting for a directory nobody is listing any more.
                with lock:
                    pending[0] -= 1
                    finished = pending[0] == 0
            if finished or not ok:
                if finished:
                    put_out(done)
                for _ in range(threads):
                    work.put(None)
                return

    pool = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    for t in pool:
        t.start()
    try:
        while True:
            try:
                item = out.get(timeout=0.5)
            except queue.Empty:
                if not any(t.is_alive() for t in pool):
                    break  # every worker died: end the walk instead of waiting forever
                continue
            if item is done:
                break
            yield from item
    finally:
        stop.set()
        for _ in range(threads):
            work.put(None)
        for t in pool:
            t.join(timeout=0.5)


def _follows_root_link(pattern: str) -> bool:
    """A root that is itself a link is followed only when the pattern is a bare variable such as
    %TEMP% or $TMPDIR: users move their temp folder with a junction on purpose. A literal entry
    or a glob match that is a link is skipped: following it could clean any folder it points at."""
    p = pattern.strip()
    if _GLOB_CHARS.intersection(p):
        return False
    if p.startswith("%") and p.endswith("%") and p.count("%") == 2:
        return True
    if p.startswith("$") and "/" not in p and "\\" not in p:
        return True
    return False


def _resolve_roots(pattern: str, matcher: Matcher, ws: _WalkStats, roots_out: list[str], seen_roots: set[str],
                   literal: bool):
    """Directory roots (path, id) and loose files (path, rel, lstat, parent_id) a pattern names."""
    if literal:
        matches = [pattern] if os.path.lexists(pattern) else []
    else:
        matches = glob.glob(expand_path(pattern))
    dir_roots, loose = [], []
    for matched in matches:
        check_sandbox(matched)
        try:
            st = os.lstat(matched)
        except OSError:
            continue
        if is_reparse_point(st):
            if literal or not _follows_root_link(pattern):
                ws.add(links=1)
                continue
            # A temp variable that points through a junction is resolved once, so the user sees where it points.
            root = os.path.realpath(matched)
            if not os.path.isdir(root):
                continue
            check_sandbox(root)  # a junction root resolves elsewhere: check where it lands
            try:
                st = os.lstat(root)
            except OSError:
                continue
        elif statmod.S_ISDIR(st.st_mode):
            root = os.path.realpath(matched)
            check_sandbox(root)
        elif statmod.S_ISREG(st.st_mode):
            rel = os.path.basename(matched)
            if matcher.match(rel, rel):
                ws.add(excluded=1)
                continue
            if ws.owner_uid is not None and st.st_uid != ws.owner_uid:
                ws.add(excluded=1)
                continue
            try:
                pid = _dir_id(os.lstat(os.path.dirname(matched) or "."))
            except OSError:
                continue
            loose.append((matched, rel, st, pid))
            continue
        else:
            continue
        key = os.path.normcase(root)
        if key in seen_roots:
            continue  # %TEMP% and %TMP% usually point at the same folder: walk it once
        seen_roots.add(key)
        roots_out.append(root)
        dir_roots.append((root, _dir_id(st)))
    return dir_roots, loose


def _iter_files(patterns: list[str] | str, matcher: Matcher, ws: _WalkStats, roots_out: list[str],
                dirs_out: list | None, threads: int = 1, literal: bool = False):
    """Yield (path, rel, lstat, parent_id) for every file the patterns name, in one walk."""
    if isinstance(patterns, str):
        patterns = [patterns]
    seen_roots = {os.path.normcase(r) for r in roots_out}
    dir_roots: list[tuple[str, DirId]] = []
    for pattern in patterns:
        roots, loose = _resolve_roots(pattern, matcher, ws, roots_out, seen_roots, literal)
        yield from loose
        dir_roots.extend(roots)
    # Many tiny roots gain nothing from threads; one or a few big ones do.
    yield from _walk_roots(dir_roots, matcher, ws, dirs_out, threads)


def _record_breakdown(result: CleanResult, rel: str, size: int, mtime: float) -> None:
    top = rel.split("\\", 1)[0] if "\\" in rel else "(files in root)"
    b = result.breakdown.setdefault(top, {"count": 0, "bytes": 0, "oldest": mtime, "newest": mtime})
    b["count"] += 1
    b["bytes"] += size
    b["oldest"] = min(b["oldest"], mtime)
    b["newest"] = max(b["newest"], mtime)


def _lock_reason(e: OSError) -> str:
    code = getattr(e, "winerror", None)
    if code == ERROR_SHARING_VIOLATION:
        return "in use by another process"
    if code == ERROR_ACCESS_DENIED:
        return "access denied"
    return e.strerror or str(e)


def _note_locked(result: CleanResult, path: str, size: int, reason: str) -> None:
    result.skipped_locked += 1
    result.locked_bytes += size
    # min-heap on size keeps the LOCKED_KEEP biggest
    heap = result._locked_heap
    item = (size, path, reason)
    if len(heap) < LOCKED_KEEP:
        heapq.heappush(heap, item)
    else:
        heapq.heappushpop(heap, item)


def _in_use_reason(in_use: dict | None, st: os.stat_result) -> str | None:
    if not in_use:
        return None
    if FAILED_SCAN in in_use:
        return "could not check whether a process has it open"
    owners = in_use.get((st.st_dev, st.st_ino))
    if not owners:
        return None
    names = ", ".join(f"{n}({pid})" for pid, n in sorted(owners)[:3])
    return f"open by {names}"


def _remove_one(item, quarantine: Quarantine | None, target_name: str, cutoff: float | None = None,
                in_use: dict | None = None):
    """Runs in a worker thread. Returns (status, path, size, detail).
    item: (path, size, readonly) or (path, size, readonly, st_dev, st_ino, parent_id) from a walk.
    Nothing is removed unless the file is still the one the walk saw, in the folder the walk saw:
    a folder swapped for a junction or symlink after the scan (while a prompt waited, say) would
    otherwise redirect the delete into wherever the link points."""
    path, size, readonly = item[0], item[1], item[2]
    ident = (item[3], item[4]) if len(item) > 4 and item[4] else None
    parent_id = item[5] if len(item) > 5 else None
    ctime_ns = item[6] if len(item) > 6 else None
    mtime_ns = item[7] if len(item) > 7 else None
    logical_size = item[8] if len(item) > 8 else None
    # st_ctime_ns too: a file system may hand a deleted file's inode number straight to a new file
    # (ext4 does), and creating a file always sets a new ctime.
    if ident is not None and ctime_ns is not None and os.name != "nt":
        ident = (*ident, ctime_ns)
    try:
        if os.name == "nt":
            return _remove_one_nt(path, size, readonly, ident, quarantine, target_name, cutoff, in_use,
                                  ctime_ns=ctime_ns, mtime_ns=mtime_ns, logical_size=logical_size)
        return _remove_one_posix(path, size, ident, parent_id, quarantine, target_name, cutoff, in_use)
    except FileNotFoundError:
        return "vanished", path, size, ""
    except PermissionError as e:
        return "locked", path, size, _lock_reason(e)
    except (OSError, shutil.Error) as e:
        if getattr(e, "errno", None) in (errno.ELOOP, errno.ENOTDIR):
            # O_NOFOLLOW | O_DIRECTORY on a folder that is now a symlink: ELOOP (macOS) or ENOTDIR (Linux)
            return "locked", path, size, "folder replaced by a link since the scan"
        return "error", path, size, f"{path}: {e}"


def _remove_one_posix(path, size, ident, parent_id, quarantine, target_name, cutoff, in_use):
    parent, name = os.path.split(path)
    # O_NOFOLLOW: a parent that became a symlink fails with ELOOP. The identity check below catches
    # a swap further up the chain: the folder we hold open must be the very one the walk listed.
    dfd = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        if parent_id is not None:
            pst = os.fstat(dfd)
            if (pst.st_dev, pst.st_ino) != tuple(parent_id):
                return "locked", path, size, "folder changed since the scan"
        st_now = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if is_reparse_point(st_now) or not statmod.S_ISREG(st_now.st_mode):
            return "locked", path, size, "no longer a regular file"
        if ident is not None and (st_now.st_dev, st_now.st_ino) != ident[:2]:
            return "locked", path, size, "file replaced since the scan"
        if cutoff is not None and st_now.st_mtime > cutoff:
            return "skipped_age", path, size, ""
        if ident is not None and len(ident) > 2 and st_now.st_ctime_ns != ident[2]:
            # same inode number, new ctime: recreated under a reused number, or changed (chmod, link)
            return "locked", path, size, "file replaced or changed since the scan"
        reason = _in_use_reason(in_use, st_now)
        if reason:
            return "locked", path, size, reason
        if quarantine is not None:
            quarantine.stash(target_name, path, size, dir_fd=dfd, st=st_now)
        else:
            # No chmod: on POSIX removing a file needs write access to its folder, not to the file,
            # and chmod follows symlinks.
            _delete_file(name, dir_fd=dfd)
        return "ok", path, size, ""
    finally:
        os.close(dfd)


def _remove_one_nt(path, size, readonly, ident, quarantine, target_name, cutoff, in_use, *,
                   ctime_ns: int | None = None, mtime_ns: int | None = None,
                   logical_size: int | None = None):
    st_now = os.lstat(path)
    if is_reparse_point(st_now):
        return "locked", path, size, "reparse point skipped"
    if not statmod.S_ISREG(st_now.st_mode):
        return "locked", path, size, "no longer a regular file"
    if ident is not None and st_now.st_ino and (st_now.st_dev, st_now.st_ino) != ident[:2]:
        return "locked", path, size, "file replaced since the scan"
    parent = os.path.dirname(path)
    # Every folder from the root down was a real folder when walked; if one is now a junction,
    # realpath no longer equals the path the walk produced.
    if os.path.normcase(os.path.realpath(parent)) != os.path.normcase(parent):
        return "locked", path, size, "folder replaced by a junction since the scan"
    if cutoff is not None and st_now.st_mtime > cutoff:
        return "skipped_age", path, size, ""
    # Windows scandir leaves st_ino == 0, so also verify creation time, mtime, and logical size
    # to refuse files replaced or rewritten in place after the scan (even with a backdated mtime).
    if ctime_ns is not None and st_now.st_ctime_ns != ctime_ns:
        return "locked", path, size, "file replaced since the scan"
    if ((mtime_ns is not None and st_now.st_mtime_ns != mtime_ns)
            or (logical_size is not None and st_now.st_size != logical_size)):
        return "locked", path, size, "file modified or replaced since the scan"
    reason = _in_use_reason(in_use, st_now)
    if reason:
        return "locked", path, size, reason
    if quarantine is not None:
        quarantine.stash(target_name, path, size, st=st_now)
    else:
        # Opened without following links, checked to still be inside `parent`, deleted through that
        # same handle (read-only flag ignored): no window for a junction swap between check and delete.
        if _delete_file(path, expect_parent=parent) is False:
            return "locked", path, size, "moved or replaced by a link since the scan"
    return "ok", path, size, ""


def _delete_file(path: str, *, dir_fd: int | None = None, expect_parent: str | None = None):
    """The one place a file is deleted. POSIX: unlink relative to dir_fd. Windows: delete through a
    handle that did not follow links, after checking it is still in expect_parent; returns False
    when it is not. Tests replace this to simulate failures."""
    if os.name == "nt":
        from yuma._win32 import delete_file_no_follow

        return delete_file_no_follow(path, expect_parent)
    os.remove(path, dir_fd=dir_fd)
    return True


def _prune_empty_dirs(dirs: list, cutoff: float, in_use: dict | None = None) -> int:
    """Remove now-empty directories, deepest first. Only dirs that were already older than
    the cutoff when walked; rmdir refuses non-empty ones, so this cannot delete content. On POSIX
    each one is removed relative to its parent, held open without following links, and only if
    it is still the folder the walk saw (an empty folder elsewhere is not ours to remove either).
    in_use: the delete step's index (macOS, Linux); a folder some process works in stays, and if
    the index could not be built no folder is pruned."""
    if in_use and FAILED_SCAN in in_use:
        return 0
    pruned = 0
    for d in sorted(dirs, key=lambda d: d[0].count(os.sep), reverse=True):
        path, mtime = d[0], d[1]
        did = d[2] if len(d) > 2 else None
        if mtime > cutoff:
            continue
        try:
            if os.name == "nt" or did is None:
                if os.path.normcase(os.path.realpath(path)) != os.path.normcase(path):
                    continue  # it, or a folder above it, became a link
                os.rmdir(path)
            else:
                parent, name = os.path.split(path)
                dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
                try:
                    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                    if (st.st_dev, st.st_ino) != tuple(did) or not statmod.S_ISDIR(st.st_mode):
                        continue
                    if in_use and (st.st_dev, st.st_ino) in in_use:
                        continue  # a process's working directory (or held open): leave it
                    os.rmdir(name, dir_fd=dfd)
                finally:
                    os.close(dfd)
            pruned += 1
        except OSError:
            pass
    return pruned


def _scan_prefixes(target: Target) -> list[str]:
    """Folders every file of this clean lies under: the fixed part (before any glob) of each
    target path. Only open files under these are looked up in /proc (dir_prefixes narrows thousands
    of stale folders to their few parents and adds the resolved spelling, which is how /proc reports them)."""
    out = []
    for pattern in target.paths:
        p = pattern if target.literal else expand_path(pattern)
        cut = min((p.find(c) for c in "*?[" if c in p), default=-1)
        if cut >= 0:
            p = os.path.dirname(p[:cut])
        out.append(p)
    return out


def clean_target(
    target: Target,
    min_age_days: int,
    dry_run: bool,
    audit_logger: AuditLogger | None = None,
    excludes: list[str] | None = None,
    quarantine: Quarantine | None = None,
    prune_empty: bool = True,
    workers: int = 8,
    walk_threads: int = 8,
    progress: Callable[[CleanResult], None] | None = None,
    collect_plan: CleanPlan | None = None,
    plan: CleanPlan | None = None,
) -> CleanResult:
    result = CleanResult(target=target.name, quarantined=quarantine is not None)
    started = time.perf_counter()
    cutoff = plan.cutoff if plan is not None else (time.time() - min_age_days * 86400)
    recheck_cutoff = cutoff if plan is not None else None
    if plan is not None and plan.overflow:
        plan = None  # too big to keep: walk again, against the cutoff the user saw
        result.rewalked = True
    matcher = Matcher((DEFAULT_EXCLUDES if target.default_excludes else []) + list(excludes or []))
    owner_uid = os.geteuid() if target.own_only and hasattr(os, "geteuid") else None
    ws = _WalkStats(owner_uid=owner_uid)
    need_dirs = (prune_empty and not dry_run) or (collect_plan is not None and prune_empty)
    dirs: list | None = [] if need_dirs else None

    workers = io_threads(workers)  # parallel deletes pay off on Windows only (see platforms.io_threads)
    pool = ThreadPoolExecutor(max_workers=workers) if (not dry_run and workers > 1) else None
    chunk: list = []
    # Linux and macOS let a program's open file be deleted under it; yuma treats it as in use instead.
    in_use = clean_in_use_index(dir_prefixes(_scan_prefixes(target))) if not dry_run else None

    def flush():
        if not chunk:
            return
        outcomes = pool.map(lambda it: _remove_one(it, quarantine, target.name, recheck_cutoff, in_use),
                            chunk) if pool else (
            _remove_one(it, quarantine, target.name, recheck_cutoff, in_use) for it in chunk
        )
        for status, path, size, detail in outcomes:
            if status == "ok":
                result.deleted += 1
                result.bytes_freed += size
                if audit_logger:
                    audit_logger.log_delete(target.name, path, size, quarantined=(quarantine is not None))
            elif status == "skipped_age":
                result.skipped_age += 1
                result.skipped_age_bytes += size
                result.bytes_expected = max(0, result.bytes_expected - size)
            elif status == "locked":
                _note_locked(result, path, size, detail)
            elif status == "vanished":
                result.vanished += 1
                result.vanished_bytes += size
            else:
                result.error_count += 1
                if len(result.errors) < MAX_ERRORS:
                    result.errors.append(detail)
                result.error_bytes += size
        chunk.clear()
        if progress:
            progress(result)

    q_opened = False
    if quarantine is not None and not dry_run:
        quarantine.open()
        q_opened = True

    try:
        if plan is not None and not dry_run:
            result.roots = list(plan.roots)
            result.scanned = plan.scanned
            result.skipped_age = plan.skipped_age
            result.skipped_excluded = plan.skipped_excluded
            result.skipped_links = plan.skipped_links
            if dirs is not None:
                dirs.extend(plan.dirs)
            for item in plan.items:
                result.bytes_expected += item[1]
                chunk.append(item)
                if len(chunk) >= CHUNK:
                    flush()
            flush()
        else:
            seen_inodes: set[tuple[int, int]] = set()
            plan_items = collect_plan.items if collect_plan is not None else None
            for fpath, rel, st, parent_id in _iter_files(target.paths, matcher, ws, result.roots, dirs,
                                                         walk_threads, target.literal):
                result.scanned += 1
                if progress and result.scanned % PROGRESS_EVERY == 0:
                    progress(result)

                if st.st_mtime > cutoff:
                    result.skipped_age += 1
                    result.skipped_age_bytes += disk_size(fpath, st)
                    if result.skipped_age_nearest == 0.0 or st.st_mtime < result.skipped_age_nearest:
                        result.skipped_age_nearest = st.st_mtime
                    continue

                fsize = disk_size(fpath, st)
                if st.st_nlink > 1 and st.st_ino:
                    key = (st.st_dev, st.st_ino)
                    if key in seen_inodes:
                        fsize = 0
                    else:
                        seen_inodes.add(key)

                result.bytes_expected += fsize
                item = ((fpath, fsize, not (st.st_mode & statmod.S_IWRITE), st.st_dev, st.st_ino, parent_id,
                         st.st_ctime_ns, st.st_mtime_ns, st.st_size)
                        if (os.name == "nt" or not st.st_ino) else
                        (fpath, fsize, not (st.st_mode & statmod.S_IWRITE), st.st_dev, st.st_ino, parent_id,
                         st.st_ctime_ns))
                if dry_run:
                    result.deleted += 1
                    result.bytes_freed += fsize
                    _record_breakdown(result, rel, fsize, st.st_mtime)
                    if plan_items is not None:
                        if len(plan_items) < PLAN_MAX_ITEMS:
                            plan_items.append(item)
                        else:
                            collect_plan.overflow = True
                            plan_items.clear()
                            plan_items = None
                            if dirs is not None:
                                dirs.clear()
                                dirs = None
                    continue

                chunk.append(item)
                if len(chunk) >= CHUNK:
                    flush()
            flush()
    finally:
        if pool:
            pool.shutdown()
        if q_opened and quarantine is not None:
            quarantine.close()
        if audit_logger:
            audit_logger.flush()

    if prune_empty and not dry_run and dirs:
        result.pruned_dirs = _prune_empty_dirs(dirs, cutoff, in_use)

    result.locked_top = [
        {"path": p, "size": s, "reason": r} for s, p, r in sorted(result._locked_heap, reverse=True)
    ]
    result._locked_heap = []
    if plan is None:
        result.skipped_links = ws.skipped_links
        result.skipped_excluded = ws.skipped_excluded
    result.roots = sorted(set(result.roots))
    if collect_plan is not None and dry_run:
        collect_plan.roots = list(result.roots)
        collect_plan.dirs = list(dirs or [])
        collect_plan.scanned = result.scanned
        collect_plan.skipped_age = result.skipped_age
        collect_plan.skipped_excluded = result.skipped_excluded
        collect_plan.skipped_links = result.skipped_links
        collect_plan.cutoff = cutoff
    result.duration_s = time.perf_counter() - started
    return result
