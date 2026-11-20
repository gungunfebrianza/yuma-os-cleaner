"""Safe file scanning and deletion for a Target. Dry-run by default."""
import fnmatch
import glob
import heapq
import os
import shutil
import queue
import stat as statmod
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from yuma.audit import AuditLogger
from yuma.paths import check_sandbox
from yuma.quarantine import Quarantine
from yuma.targets import Target

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32

# Never touched, on top of user excludes. Live app session dirs living in %TEMP%.
DEFAULT_EXCLUDES = ["claude"]

LOCKED_KEEP = 20  # biggest locked files remembered per target
CHUNK = 2000  # files handled per parallel batch
PROGRESS_EVERY = 1000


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
    duration_s: float = 0.0
    roots: list[str] = field(default_factory=list)
    # biggest files that could not be removed: {"path", "size", "reason"}
    locked_top: list[dict] = field(default_factory=list)
    # top-level subfolder (relative to its root) -> {"count", "bytes", "oldest", "newest"}
    breakdown: dict[str, dict] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    _locked_heap: list = field(default_factory=list, repr=False)

    @property
    def gap_bytes(self) -> int:
        """Bytes that passed the age filter but were not freed."""
        return self.bytes_expected - self.bytes_freed


def is_reparse_point(st: os.stat_result) -> bool:
    """Symlink or Windows junction/mount point: never followed."""
    if statmod.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def tree_stats(root: str) -> tuple[int, int, float]:
    """(bytes, files, newest mtime) of a folder, its sub-folders included. Junctions and
    symlinks are not followed, but their own mtime still counts as activity."""
    total = files = 0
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
                    total += st.st_size
                    files += 1
    return total, files, newest


class Matcher:
    """Exclude globs, compiled once. A pattern without a path separator matches a single
    file/folder name; one with a separator matches the path relative to the scan root.
    Case-insensitive. Because the walk prunes excluded folders, matching an entry's own name
    or relative path is enough."""

    def __init__(self, patterns: list[str]):
        self.names: list[str] = []
        self.paths: list[str] = []
        for pat in patterns:
            p = pat.replace("/", "\\").lower().rstrip("\\")
            if not p:
                continue
            (self.paths if "\\" in p else self.names).append(p)

    def match(self, rel: str, name: str) -> bool:
        rel_l, name_l = rel.lower(), name.lower()
        for p in self.names:
            if fnmatch.fnmatchcase(name_l, p):
                return True
        for p in self.paths:
            if fnmatch.fnmatchcase(rel_l, p):
                return True
        return False


def is_excluded(rel_path: str, patterns: list[str]) -> bool:
    """True if any component of rel_path (or a leading path prefix) matches. Convenience
    wrapper over Matcher for callers that hold a whole path."""
    m = Matcher(patterns)
    parts = rel_path.replace("/", "\\").split("\\")
    return any(m.match("\\".join(parts[: i + 1]), part) for i, part in enumerate(parts))


class _WalkStats:
    def __init__(self):
        self.skipped_links = 0
        self.skipped_excluded = 0
        self._lock = threading.Lock()

    def add(self, links: int = 0, excluded: int = 0) -> None:
        with self._lock:
            self.skipped_links += links
            self.skipped_excluded += excluded


def _scan_dir(current: str, rel_prefix: str, matcher: Matcher, ws: _WalkStats):
    """List one directory. Returns (files, subdirs): files are (path, rel, lstat),
    subdirs are (path, rel, mtime). Reparse points and excluded names are dropped."""
    files, subdirs = [], []
    links = excluded = 0
    try:
        it = os.scandir(current)
    except OSError:
        return files, subdirs
    with it:
        for entry in it:
            name = entry.name
            rel = rel_prefix + "\\" + name if rel_prefix else name
            if matcher.match(rel, name):
                excluded += 1
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if is_reparse_point(st):
                links += 1
                continue
            if statmod.S_ISDIR(st.st_mode):
                subdirs.append((entry.path, rel, st.st_mtime))
            elif statmod.S_ISREG(st.st_mode):
                files.append((entry.path, rel, st))
    if links or excluded:
        ws.add(links, excluded)
    return files, subdirs


def _walk(root: str, matcher: Matcher, ws: _WalkStats, dirs_out: list, threads: int = 1):
    """Yield (path, rel_path, lstat) for files under root. Never descends into or yields
    reparse points, so every yielded path is physically inside root. On Windows the stat
    comes from the directory listing itself, so there is no per-file syscall.
    Visited sub-directories are appended to dirs_out as (path, mtime_at_walk).
    threads > 1 lists directories in parallel (directory listing is I/O bound); file order
    is then unspecified."""
    if threads <= 1:
        stack = [(root, "")]
        while stack:
            current, rel_prefix = stack.pop()
            files, subdirs = _scan_dir(current, rel_prefix, matcher, ws)
            for path, rel, mtime in subdirs:
                stack.append((path, rel))
                dirs_out.append((path, mtime))
            yield from files
        return
    yield from _walk_threaded(root, matcher, ws, dirs_out, threads)


def _walk_threaded(root: str, matcher: Matcher, ws: _WalkStats, dirs_out: list, threads: int):
    work: queue.Queue = queue.Queue()
    out: queue.Queue = queue.Queue(maxsize=20000)
    stop = threading.Event()
    done = object()
    lock = threading.Lock()
    pending = [1]  # directories queued or being listed
    work.put((root, ""))

    def put_out(item) -> bool:
        while not stop.is_set():
            try:
                out.put(item, timeout=0.2)
                return True
            except queue.Full:
                continue
        return False

    def worker():
        while True:
            item = work.get()
            if item is None:
                return
            current, rel_prefix = item
            files, subdirs = _scan_dir(current, rel_prefix, matcher, ws)
            with lock:
                pending[0] += len(subdirs)
            for path, rel, mtime in subdirs:
                dirs_out.append((path, mtime))
                work.put((path, rel))
            ok = True
            for f in files:
                if not put_out(f):
                    ok = False
                    break
            with lock:
                pending[0] -= 1
                finished = pending[0] == 0
            if finished or not ok:
                put_out(done)
                for _ in range(threads):
                    work.put(None)
                return

    pool = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
    for t in pool:
        t.start()
    try:
        while True:
            item = out.get()
            if item is done:
                break
            yield item
    finally:
        stop.set()
        for _ in range(threads):
            work.put(None)


def _iter_files(pattern: str, matcher: Matcher, ws: _WalkStats, roots_out: list[str], dirs_out: list,
                threads: int = 1, literal: bool = False):
    if literal:
        matches = [pattern] if os.path.lexists(pattern) else []
    else:
        matches = glob.glob(os.path.expanduser(os.path.expandvars(pattern)))
    for matched in matches:
        check_sandbox(matched)
        try:
            st = os.lstat(matched)
        except OSError:
            continue
        if statmod.S_ISDIR(st.st_mode) or is_reparse_point(st):
            # A root that is itself a junction is resolved once, so the user sees where it points.
            root = os.path.realpath(matched)
            if not os.path.isdir(root):
                continue
            check_sandbox(root)  # a junction root resolves elsewhere: check where it lands
            if os.path.normcase(root) in {os.path.normcase(r) for r in roots_out}:
                continue  # %TEMP% and %TMP% usually point at the same folder: walk it once
            roots_out.append(root)
            yield from _walk(root, matcher, ws, dirs_out, threads)
        elif statmod.S_ISREG(st.st_mode):
            rel = os.path.basename(matched)
            if matcher.match(rel, rel):
                ws.skipped_excluded += 1
                continue
            yield matched, rel, st


def _record_breakdown(result: CleanResult, rel: str, st: os.stat_result) -> None:
    top = rel.split("\\", 1)[0] if "\\" in rel else "(files in root)"
    b = result.breakdown.setdefault(top, {"count": 0, "bytes": 0, "oldest": st.st_mtime, "newest": st.st_mtime})
    b["count"] += 1
    b["bytes"] += st.st_size
    b["oldest"] = min(b["oldest"], st.st_mtime)
    b["newest"] = max(b["newest"], st.st_mtime)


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


def _remove_one(item, quarantine: Quarantine | None, target_name: str):
    """Runs in a worker thread. Returns (status, path, size, detail)."""
    path, size, readonly = item
    try:
        if quarantine is not None:
            quarantine.stash(target_name, path, size)
        else:
            if readonly:
                # A read-only file is not "locked": clear the flag, then remove.
                os.chmod(path, statmod.S_IWRITE)
            os.remove(path)
        return "ok", path, size, ""
    except FileNotFoundError:
        return "vanished", path, size, ""
    except PermissionError as e:
        return "locked", path, size, _lock_reason(e)
    except (OSError, shutil.Error) as e:
        return "error", path, size, f"{path}: {e}"


def _prune_empty_dirs(dirs: list, cutoff: float) -> int:
    """Remove now-empty directories, deepest first. Only dirs that were already older than
    the cutoff when walked; os.rmdir refuses non-empty ones, so this cannot delete content."""
    pruned = 0
    for path, mtime in sorted(dirs, key=lambda d: d[0].count(os.sep), reverse=True):
        if mtime > cutoff:
            continue
        try:
            os.rmdir(path)
            pruned += 1
        except OSError:
            pass
    return pruned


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
) -> CleanResult:
    result = CleanResult(target=target.name, quarantined=quarantine is not None)
    started = time.monotonic()
    cutoff = time.time() - min_age_days * 86400
    matcher = Matcher((DEFAULT_EXCLUDES if target.default_excludes else []) + list(excludes or []))
    ws = _WalkStats()
    dirs: list = []

    pool = ThreadPoolExecutor(max_workers=workers) if (not dry_run and workers > 1) else None
    chunk: list = []

    def flush():
        if not chunk:
            return
        outcomes = pool.map(lambda it: _remove_one(it, quarantine, target.name), chunk) if pool else (
            _remove_one(it, quarantine, target.name) for it in chunk
        )
        for status, path, size, detail in outcomes:
            if status == "ok":
                result.deleted += 1
                result.bytes_freed += size
                if audit_logger:
                    audit_logger.log_delete(target.name, path, size)
            elif status == "locked":
                _note_locked(result, path, size, detail)
            elif status == "vanished":
                result.vanished += 1
                result.vanished_bytes += size
            else:
                result.errors.append(detail)
                result.error_bytes += size
        chunk.clear()
        if progress:
            progress(result)

    try:
        for pattern in target.paths:
            for fpath, rel, st in _iter_files(pattern, matcher, ws, result.roots, dirs, walk_threads, target.literal):
                result.scanned += 1
                if progress and result.scanned % PROGRESS_EVERY == 0:
                    progress(result)

                if st.st_mtime > cutoff:
                    result.skipped_age += 1
                    continue

                result.bytes_expected += st.st_size
                if dry_run:
                    result.deleted += 1
                    result.bytes_freed += st.st_size
                    _record_breakdown(result, rel, st)
                    continue

                chunk.append((fpath, st.st_size, not st.st_mode & statmod.S_IWRITE))
                if len(chunk) >= CHUNK:
                    flush()
        flush()
    finally:
        if pool:
            pool.shutdown()

    if audit_logger:
        audit_logger.flush()
    if prune_empty and not dry_run:
        result.pruned_dirs = _prune_empty_dirs(dirs, cutoff)

    result.locked_top = [
        {"path": p, "size": s, "reason": r} for s, p, r in sorted(result._locked_heap, reverse=True)
    ]
    result._locked_heap = []
    result.skipped_links = ws.skipped_links
    result.skipped_excluded = ws.skipped_excluded
    result.roots = sorted(set(result.roots))
    result.duration_s = time.monotonic() - started
    return result
