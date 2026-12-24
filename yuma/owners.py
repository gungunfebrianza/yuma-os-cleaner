"""Who holds a file open? Windows Restart Manager (rstrtmgr), libproc on macOS (lsof as the
fallback), /proc on Linux."""
import os
import stat as statmod
import subprocess
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar

from yuma._win32 import restart_manager_owners
from yuma.platforms import IS_LINUX, IS_MAC, IS_WINDOWS

LSOF_TIMEOUT_S = 15
INDEX_TTL_S = 0.0  # fresh by default: a stale answer could call an open file free
SHARED_TTL_S = 5.0  # inside shared_index(): one /proc scan serves every clean of a pass for this long
COVER_LIMIT = 32  # most prefixes a /proc scan is filtered by (each maps line is tested against all)

Owner = tuple[int, str]


def owners_of(path: str | list[str], *, fail_closed: bool = False) -> list[Owner]:
    """(pid, app name) of processes that have `path` (or any of a list of paths) open. Empty when
    none, or on any failure unless fail_closed=True (which returns a sentinel owner on OS error so
    deletion paths do not falsely treat an unreadable check as unlocked)."""
    paths = [path] if isinstance(path, str) else list(path)
    if not paths:
        return []
    if IS_LINUX:
        found: dict[int, str] = {}
        for owners in owners_map(paths, fail_closed=fail_closed).values():
            found.update(owners)
        return sorted(found.items())
    if IS_MAC:
        if _mac_index_ok():
            found = {}
            for owners in owners_map(paths, fail_closed=fail_closed).values():
                found.update(owners)
            return sorted(found.items())
        return _lsof(paths, fail_closed=fail_closed)
    if not IS_WINDOWS:
        return []
    if not fail_closed:
        return restart_manager_owners(paths)
    try:
        return restart_manager_owners(paths, strict=True)
    except OSError:
        return [(0, "unknown(rm-error)")]


def per_path_supported() -> bool:
    """owners_map answers for many paths with one system query (Linux /proc, macOS lsof). On
    Windows each Restart Manager answer covers the whole batch, so callers bisect instead."""
    return IS_LINUX or IS_MAC


def _mac_index_ok() -> bool:
    """macOS answers from libproc unless YUMA_OWNERS=lsof asks for the old way (or libproc cannot load)."""
    if not IS_MAC or os.environ.get("YUMA_OWNERS", "").lower() == "lsof":
        return False
    from yuma import libproc

    return libproc.available()


def index_supported() -> bool:
    """open_file_index() can answer here: Linux (/proc) and macOS (libproc). A clean then keeps
    every file some process has open, mapped or works in, instead of deleting it under that process."""
    return IS_LINUX or _mac_index_ok()


def mac_scan(prefixes: tuple[str, ...] | None = None) -> dict[tuple[int, int], set[Owner]]:
    """libproc.scan(), the macOS counterpart of scan_proc() (tests replace either one)."""
    from yuma import libproc

    return libproc.scan(prefixes=prefixes)


def _scan(prefixes: tuple[str, ...] | None) -> dict[tuple[int, int], set[Owner]]:
    if IS_LINUX:
        return scan_proc(prefixes=prefixes)
    return mac_scan(prefixes)


def owners_map(paths: list[str], *, fail_closed: bool = False) -> dict[str, list[Owner]]:
    """path -> processes that hold it open, for the paths someone holds. One system query."""
    if not paths:
        return {}
    if IS_LINUX or _mac_index_ok():
        # Filter by the folders, not the thousands of files: every maps line of every process is
        # tested against each prefix (4,206 file prefixes: 335 ms; their temp root: 52 ms).
        try:
            index = open_file_index(prefixes=path_prefixes(cover_dirs(paths)), strict=IS_MAC)
        except OSError:
            return _lsof_map(paths, fail_closed=fail_closed)  # libproc failed: the old way
        if not index:
            return {}
        out: dict[str, list[Owner]] = {}
        for p in paths:
            key = _key(p)
            if key is not None and key in index:
                out[p] = sorted(index[key])
        return out
    if IS_MAC:
        return _lsof_map(paths, fail_closed=fail_closed)
    owners = owners_of(paths, fail_closed=fail_closed)
    return {p: owners for p in paths} if owners else {}


def _key(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path, follow_symlinks=False)
    except OSError:
        return None
    return st.st_dev, st.st_ino


# --- Linux: /proc ------------------------------------------------------------------------------

_INDEX_LOCK = threading.Lock()
_INDEX: tuple[float, dict[tuple[int, int], set[Owner]]] | None = None


def _comm(pid_dir: str) -> str:
    try:
        with open(os.path.join(pid_dir, "comm"), encoding="utf-8", errors="replace") as fh:
            return fh.read().strip() or "?"
    except OSError:
        return "?"


def scan_proc(proc_root: str = "/proc", skip_pid: int | None = None,
              prefixes: tuple[str, ...] | None = None) -> dict[tuple[int, int], set[Owner]]:
    """(st_dev, st_ino) -> {(pid, name)} of every regular file or directory a process has open,
    plus each process's working directory. Only processes we may inspect (our own user's, or all
    of them as root) are seen; the others cannot have our files open through a path we could
    delete anyway, except root's, which is the system's business.
    prefixes: only files whose path starts with one of these are looked at. The link is read
    first (readlink never touches the file system the file lives on) and only matches are
    stat'ed, so a process holding a file on a dead network mount cannot hang the scan."""
    index: dict[tuple[int, int], set[Owner]] = {}
    bprefixes = tuple(os.fsencode(p) for p in prefixes) if prefixes is not None else ()
    try:
        with os.scandir(proc_root) as it:
            pids = [e.name for e in it if e.name.isdigit()]
    except OSError:
        return index
    for pid_s in pids:
        pid = int(pid_s)
        if pid == skip_pid:
            continue
        pid_dir = os.path.join(proc_root, pid_s)
        name: str | None = None
        fd_dir = os.path.join(pid_dir, "fd")
        try:
            with os.scandir(fd_dir) as it:
                targets = [e.path for e in it]
        except OSError:
            continue  # gone, or not ours
        targets.append(os.path.join(pid_dir, "cwd"))
        if prefixes is not None:
            # Memory-mapped files hold no descriptor once mapped: a loaded library, a model or a
            # database a program keeps in memory from temp. Only under the prefixes (every process
            # maps dozens of system libraries; those are not ours to look at).
            for mpath in _mapped_paths(os.path.join(pid_dir, "maps"), prefixes, bprefixes):
                try:
                    st = os.stat(mpath)
                except OSError:
                    continue
                if statmod.S_ISREG(st.st_mode):
                    if name is None:
                        name = _comm(pid_dir)
                    index.setdefault((st.st_dev, st.st_ino), set()).add((pid, name))
        for t in targets:
            try:
                dest = os.readlink(t)
            except OSError:
                continue
            if not dest.startswith("/"):
                continue  # socket:[...], pipe:[...], anon_inode:...
            if prefixes is not None and not dest.startswith(prefixes):
                continue
            try:
                st = os.stat(t)  # follows the magic link to the open file itself
            except OSError:
                continue
            if not (statmod.S_ISREG(st.st_mode) or statmod.S_ISDIR(st.st_mode)):
                continue
            if name is None:
                name = _comm(pid_dir)
            index.setdefault((st.st_dev, st.st_ino), set()).add((pid, name))
    return index


def _mapped_paths(maps_file: str, prefixes: tuple[str, ...], bprefixes: tuple[bytes, ...] = ()) -> set[str]:
    """Paths of files mapped into a process (`/proc/<pid>/maps`, 6th column) under prefixes.
    Read as bytes and searched whole first: most processes map nothing from temp, and a substring
    search is far cheaper than decoding and testing each of their hundreds of lines."""
    out: set[str] = set()
    bprefixes = bprefixes or tuple(os.fsencode(p) for p in prefixes)
    try:
        with open(maps_file, "rb") as fh:
            data = fh.read()
    except OSError:
        return out
    if not any(b" " + bp in data for bp in bprefixes):
        return out
    for line in data.split(b"\n"):
        i = line.find(b" /")
        if i < 0:
            continue
        raw = line[i + 1:]
        if raw.endswith(b" (deleted)") or not raw.startswith(bprefixes):
            continue
        out.add(os.fsdecode(raw))
    return out


def cover_dirs(paths, limit: int = COVER_LIMIT) -> list[str]:
    """Few folders that hold every one of paths: their folders, minus those inside another, and
    while there are more than limit, their parents. A wider prefix only costs a few more matches,
    which callers drop anyway (they look up the exact files)."""
    level = {os.path.dirname(p) or p for p in paths if p}
    while True:
        kept: set[str] = set()
        for d in sorted(level, key=len):
            up, inside = d, False
            while True:
                if up in kept:
                    inside = True
                    break
                nxt = os.path.dirname(up)
                if nxt == up:
                    break
                up = nxt
            if not inside:
                kept.add(d)
        if len(kept) <= limit:
            return sorted(kept)
        parents = {os.path.dirname(d) or d for d in kept}
        if parents == kept:
            return sorted(kept)
        level = parents


def path_prefixes(paths) -> tuple[str, ...]:
    """Resolved spellings of paths, for scan_proc(prefixes=...): /proc reports resolved paths."""
    out = set()
    for p in paths:
        if not p:
            continue
        out.add(p)
        try:
            out.add(os.path.realpath(p))
        except (OSError, ValueError):
            pass
    return tuple(sorted(out))


def dir_prefixes(dirs) -> tuple[str, ...]:
    """scan_proc(prefixes=...) for files anywhere under dirs: a few covering folders, both spellings."""
    return path_prefixes(cover_dirs([os.path.join(d, "x") for d in dirs if d]))


class _Shared:
    def __init__(self, max_age_s: float, prefixes: tuple[str, ...]):
        self.max_age_s = max_age_s
        self.prefixes = prefixes
        self.index: dict[tuple[int, int], set[Owner]] | None = None
        self.at = 0.0


_SHARED: ContextVar[_Shared | None] = ContextVar("yuma_shared_index", default=None)


@contextmanager
def shared_index(prefixes=(), max_age_s: float = SHARED_TTL_S):
    """Within this block, filtered open_file_index() calls share one /proc scan while it is younger
    than max_age_s and covers what they ask for. A pass that cleans 60 temp entries then scans
    /proc about once instead of 60 times (50 ms each, every program's memory map read). The answer
    is never older than max_age_s: no staler than the scan a single long clean already works from.
    prefixes: the folders the pass works under (the temp roots), so the first scan covers them all
    instead of growing one entry at a time. Nested blocks use the outer one."""
    if _SHARED.get() is not None:
        yield
        return
    token = _SHARED.set(_Shared(max_age_s, dir_prefixes(prefixes) if prefixes else ()))
    try:
        yield
    finally:
        _SHARED.reset(token)


def open_file_index(max_age_s: float = INDEX_TTL_S,
                    prefixes: tuple[str, ...] | None = None, *, strict: bool = False) -> dict[tuple[int, int], set[Owner]]:
    """scan_proc() (Linux) or libproc.scan() (macOS), cached for max_age_s when unfiltered. Empty
    elsewhere: there, use owners_of. On macOS a failed scan raises OSError with strict=True, and
    otherwise returns {} (callers that delete pass strict through clean_in_use_index)."""
    if not index_supported():
        return {}
    try:
        return _open_file_index(max_age_s, prefixes)
    except OSError:
        if strict:
            raise
        return {}


def clean_in_use_index(prefixes: tuple[str, ...]) -> dict[tuple[int, int], set[Owner]] | None:
    """The in-use index a delete checks each file against, or None where none can be built.
    A failed scan gives the FAILED_SCAN marker: every file then counts as possibly in use and stays."""
    if not index_supported():
        return None
    try:
        return open_file_index(prefixes=prefixes, strict=True)
    except OSError:
        return {FAILED_SCAN: {(0, "unknown(scan-error)")}}


FAILED_SCAN = (-1, -1)  # marker key: the scan failed, so every file counts as possibly in use


def _open_file_index(max_age_s: float, prefixes: tuple[str, ...] | None) -> dict[tuple[int, int], set[Owner]]:
    global _INDEX
    if prefixes is not None:
        sh = _SHARED.get()
        if sh is None:
            return _scan(prefixes)
        now = time.monotonic()
        covered = all(p.startswith(sh.prefixes) for p in prefixes) if sh.prefixes else False
        if sh.index is not None and covered and now - sh.at <= sh.max_age_s:
            return sh.index
        if not covered:
            sh.prefixes = dir_prefixes((*sh.prefixes, *prefixes))
        sh.index = _scan(sh.prefixes)
        sh.at = time.monotonic()
        return sh.index
    now = time.monotonic()
    with _INDEX_LOCK:
        if _INDEX is not None and now - _INDEX[0] <= max_age_s:
            return _INDEX[1]
        index = _scan(None)
        _INDEX = (time.monotonic(), index)
        return index


def invalidate_index() -> None:
    global _INDEX
    with _INDEX_LOCK:
        _INDEX = None


# --- macOS: lsof -------------------------------------------------------------------------------

def parse_lsof(text: str) -> list[Owner]:
    """`lsof -F pc` output: a 'p<pid>' line, then 'c<command>', per process."""
    found, pid = {}, None
    for line in text.splitlines():
        if line.startswith("p"):
            try:
                pid = int(line[1:])
            except ValueError:
                pid = None
        elif line.startswith("c") and pid is not None:
            found[pid] = line[1:]
    return sorted(found.items())


def parse_lsof_names(text: str) -> dict[str, dict[int, str]]:
    """`lsof -F pcn` output: name (path) -> {pid: command}."""
    out: dict[str, dict[int, str]] = {}
    pid, cmd = None, ""
    for line in text.splitlines():
        if not line:
            continue
        tag, val = line[0], line[1:]
        if tag == "p":
            try:
                pid, cmd = int(val), ""
            except ValueError:
                pid = None
        elif tag == "c":
            cmd = val
        elif tag == "n" and pid is not None:
            out.setdefault(val, {})[pid] = cmd
    return out


LSOF_BATCH_MAX_PATHS = 200
LSOF_BATCH_MAX_BYTES = 64 * 1024  # stay well below macOS ARG_MAX (256 KB - 1 MB)


def _chunk_paths(paths: list[str], max_paths: int = LSOF_BATCH_MAX_PATHS,
                 max_bytes: int = LSOF_BATCH_MAX_BYTES) -> list[list[str]]:
    chunks: list[list[str]] = []
    cur: list[str] = []
    cur_bytes = 0
    for p in paths:
        pb = len(p.encode("utf-8", errors="surrogateescape")) + 1
        if cur and (len(cur) >= max_paths or cur_bytes + pb > max_bytes):
            chunks.append(cur)
            cur, cur_bytes = [], 0
        cur.append(p)
        cur_bytes += pb
    if cur:
        chunks.append(cur)
    return chunks


def _run_lsof(fields: str, paths: list[str], *, strict: bool = False) -> str:
    try:
        # exit code 1 just means nobody has them open
        r = subprocess.run(["lsof", "-w", "-F", fields, "--", *paths], capture_output=True, text=True,
                           errors="replace", timeout=LSOF_TIMEOUT_S, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        if strict:
            raise
        return ""
    if r.returncode not in (0, 1) and strict:
        raise OSError(f"lsof exited with code {r.returncode}")
    return r.stdout


def _lsof(paths: list[str], *, fail_closed: bool = False) -> list[Owner]:
    paths = [p for p in paths if os.path.lexists(p)]
    if not paths:
        return []
    found: dict[int, str] = {}
    for chunk in _chunk_paths(paths):
        try:
            text = _run_lsof("pc", chunk, strict=fail_closed)
        except (OSError, subprocess.SubprocessError):
            if fail_closed:
                found[0] = "unknown(lsof-error)"
            continue
        for pid, cmd in parse_lsof(text):
            found[pid] = cmd
    return sorted(found.items())


def _lsof_map(paths: list[str], *, fail_closed: bool = False) -> dict[str, list[Owner]]:
    """Chunked lsof runs for every path (prevents ARG_MAX / E2BIG on large batches).
    lsof reports resolved names (/private/var/... for /var/...), so each input is matched by its
    own spelling and by its realpath. When fail_closed=True, a failed chunk marks its paths as
    held by an unknown process so active folders are never deleted on lsof errors."""
    paths = [p for p in paths if os.path.lexists(p)]
    if not paths:
        return {}
    out: dict[str, list[Owner]] = {}
    for chunk in _chunk_paths(paths):
        try:
            text = _run_lsof("pcn", chunk, strict=fail_closed)
        except (OSError, subprocess.SubprocessError):
            if fail_closed:
                for p in chunk:
                    out[p] = [(0, "unknown(lsof-error)")]
            continue
        by_name = parse_lsof_names(text)
        if not by_name:
            continue
        for p in chunk:
            hit = by_name.get(p) or by_name.get(os.path.realpath(p))
            if hit:
                out[p] = sorted(hit.items())
    return out
