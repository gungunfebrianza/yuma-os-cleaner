"""Safe file scanning and deletion for a Target. Dry-run by default."""
import fnmatch
import glob
import heapq
import os
import queue
import re
import shutil
import stat as statmod
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from yuma._win32 import compressed_file_size
from yuma.audit import AuditLogger
from yuma.paths import check_sandbox
from yuma.quarantine import Quarantine
from yuma.targets import Target

FILE_ATTRIBUTE_SPARSE_FILE = 0x200
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_ATTRIBUTE_COMPRESSED = 0x800
FILE_ATTRIBUTE_OFFLINE = 0x1000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
ERROR_ACCESS_DENIED = 5
ERROR_SHARING_VIOLATION = 32

# Never touched, on top of user excludes. Live app session dirs living in %TEMP%.
DEFAULT_EXCLUDES = ["claude"]

LOCKED_KEEP = 20  # biggest locked files remembered per target
CHUNK = 2000  # files handled per parallel batch
PROGRESS_EVERY = 1000


@dataclass
class CleanPlan:
    """Reusable candidate list collected during a dry-run preview so --execute avoids re-walking."""
    items: list[tuple[str, int, bool]] = field(default_factory=list)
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


def is_cloud_placeholder(st: os.stat_result) -> bool:
    """True for OneDrive / cloud-only placeholder files that occupy 0 bytes locally."""
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE))


def disk_size(path: str, st: os.stat_result) -> int:
    """Actual local disk space a file occupies: 0 for cloud placeholders, allocated size for
    sparse/compressed NTFS files, logical st_size for ordinary files (zero extra syscalls)."""
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE):
        return 0
    if attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED):
        csize = compressed_file_size(path)
        if csize is not None:
            return csize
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


class Matcher:
    """Exclude globs, compiled once into combined regexes. A pattern without a path separator matches
    a single file/folder name; one with a separator matches the path relative to the scan root.
    Case-insensitive. Because the walk prunes excluded folders, matching an entry's own name or
    relative path is enough."""

    def __init__(self, patterns: list[str]):
        self.names: list[str] = []
        self.paths: list[str] = []
        for pat in patterns:
            p = pat.replace("/", "\\").lower().rstrip("\\")
            if not p:
                continue
            (self.paths if "\\" in p else self.names).append(p)
        self._name_re = re.compile("|".join(fnmatch.translate(p) for p in self.names)) if self.names else None
        self._path_re = re.compile("|".join(fnmatch.translate(p) for p in self.paths)) if self.paths else None

    def match(self, rel: str, name: str) -> bool:
        if self._name_re is None and self._path_re is None:
            return False
        if self._name_re is not None and self._name_re.match(name.lower()):
            return True
        if self._path_re is not None and self._path_re.match(rel.lower()):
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
    has_rules = matcher._name_re is not None or matcher._path_re is not None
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
            if statmod.S_ISDIR(st.st_mode):
                subdirs.append((entry.path, rel, st.st_mtime))
            elif statmod.S_ISREG(st.st_mode):
                files.append((entry.path, rel, st))
    if links or excluded:
        ws.add(links, excluded)
    return files, subdirs


def _walk(root: str, matcher: Matcher, ws: _WalkStats, dirs_out: list | None, threads: int = 1):
    """Yield (path, rel_path, lstat) for files under root. Never descends into or yields
    reparse points, so every yielded path is physically inside root. On Windows the stat
    comes from the directory listing itself, so there is no per-file syscall.
    Visited sub-directories are appended to dirs_out (when provided) as (path, mtime_at_walk).
    threads > 1 lists directories in parallel (directory listing is I/O bound); file order
    is then unspecified."""
    if threads <= 1:
        stack = [(root, "")]
        while stack:
            current, rel_prefix = stack.pop()
            files, subdirs = _scan_dir(current, rel_prefix, matcher, ws)
            for path, rel, mtime in subdirs:
                stack.append((path, rel))
                if dirs_out is not None:
                    dirs_out.append((path, mtime))
            yield from files
        return
    yield from _walk_threaded(root, matcher, ws, dirs_out, threads)


def _walk_threaded(root: str, matcher: Matcher, ws: _WalkStats, dirs_out: list | None, threads: int):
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
            current, rel_prefix = item
            files, subdirs = _scan_dir(current, rel_prefix, matcher, ws)
            with lock:
                pending[0] += len(subdirs)
                if dirs_out is not None and subdirs:
                    dirs_out.extend((path, mtime) for path, _rel, mtime in subdirs)
            for path, rel, _mtime in subdirs:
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
            item = out.get()
            if item is done:
                break
            yield item
    finally:
        stop.set()
        for _ in range(threads):
            work.put(None)
        for t in pool:
            t.join(timeout=0.5)


def _iter_files(pattern: str, matcher: Matcher, ws: _WalkStats, roots_out: list[str], dirs_out: list | None,
                threads: int = 1, literal: bool = False):
    if literal:
        matches = [pattern] if os.path.lexists(pattern) else []
    else:
        matches = glob.glob(os.path.expanduser(os.path.expandvars(pattern)))
    seen_roots = {os.path.normcase(r) for r in roots_out}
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
            key = os.path.normcase(root)
            if key in seen_roots:
                continue  # %TEMP% and %TMP% usually point at the same folder: walk it once
            seen_roots.add(key)
            roots_out.append(root)
            yield from _walk(root, matcher, ws, dirs_out, threads)
        elif statmod.S_ISREG(st.st_mode):
            rel = os.path.basename(matched)
            if matcher.match(rel, rel):
                ws.skipped_excluded += 1
                continue
            yield matched, rel, st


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


def _remove_one(item, quarantine: Quarantine | None, target_name: str, cutoff: float | None = None):
    """Runs in a worker thread. Returns (status, path, size, detail)."""
    path, size, readonly = item
    try:
        # Close TOCTOU window: never chmod/delete a symlink/reparse point swapped in after scan,
        # nor a file modified after the cutoff while waiting on user confirmation.
        st_now = os.lstat(path)
        if is_reparse_point(st_now):
            return "locked", path, size, "reparse point skipped"
        if cutoff is not None and st_now.st_mtime > cutoff:
            return "skipped_age", path, size, ""
        if quarantine is not None:
            quarantine.stash(target_name, path, size)
        else:
            if readonly or not (st_now.st_mode & statmod.S_IWRITE):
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
    collect_plan: CleanPlan | None = None,
    plan: CleanPlan | None = None,
) -> CleanResult:
    result = CleanResult(target=target.name, quarantined=quarantine is not None)
    started = time.perf_counter()
    cutoff = plan.cutoff if plan is not None else (time.time() - min_age_days * 86400)
    matcher = Matcher((DEFAULT_EXCLUDES if target.default_excludes else []) + list(excludes or []))
    ws = _WalkStats()
    need_dirs = (prune_empty and not dry_run) or (collect_plan is not None and prune_empty)
    dirs: list | None = [] if need_dirs else None

    pool = ThreadPoolExecutor(max_workers=workers) if (not dry_run and workers > 1) else None
    chunk: list = []

    recheck_cutoff = cutoff if plan is not None else None

    def flush():
        if not chunk:
            return
        outcomes = pool.map(lambda it: _remove_one(it, quarantine, target.name, recheck_cutoff), chunk) if pool else (
            _remove_one(it, quarantine, target.name, recheck_cutoff) for it in chunk
        )
        for status, path, size, detail in outcomes:
            if status == "ok":
                result.deleted += 1
                result.bytes_freed += size
                if audit_logger:
                    audit_logger.log_delete(target.name, path, size)
            elif status == "skipped_age":
                result.skipped_age += 1
                result.bytes_expected = max(0, result.bytes_expected - size)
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
            for pattern in target.paths:
                for fpath, rel, st in _iter_files(pattern, matcher, ws, result.roots, dirs, walk_threads, target.literal):
                    result.scanned += 1
                    if progress and result.scanned % PROGRESS_EVERY == 0:
                        progress(result)

                    if st.st_mtime > cutoff:
                        result.skipped_age += 1
                        continue

                    fsize = disk_size(fpath, st)
                    if st.st_nlink > 1 and st.st_ino:
                        key = (st.st_dev, st.st_ino)
                        if key in seen_inodes:
                            fsize = 0
                        else:
                            seen_inodes.add(key)

                    result.bytes_expected += fsize
                    readonly = not (st.st_mode & statmod.S_IWRITE)
                    if dry_run:
                        result.deleted += 1
                        result.bytes_freed += fsize
                        _record_breakdown(result, rel, fsize, st.st_mtime)
                        if collect_plan is not None:
                            collect_plan.items.append((fpath, fsize, readonly))
                        continue

                    chunk.append((fpath, fsize, readonly))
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
        result.pruned_dirs = _prune_empty_dirs(dirs, cutoff)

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
