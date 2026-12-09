"""Who holds a file open? Windows Restart Manager (rstrtmgr), lsof on macOS, /proc on Linux."""
import os
import stat as statmod
import subprocess
import threading
import time

from yuma._win32 import restart_manager_owners
from yuma.platforms import IS_LINUX, IS_MAC, IS_WINDOWS

LSOF_TIMEOUT_S = 15
INDEX_TTL_S = 0.0  # fresh by default: a stale answer could call an open file free

Owner = tuple[int, str]


def owners_of(path: str | list[str]) -> list[Owner]:
    """(pid, app name) of processes that have `path` (or any of a list of paths) open. Empty when
    none, or on any failure (best effort: a missing answer must never break a report)."""
    paths = [path] if isinstance(path, str) else list(path)
    if not paths:
        return []
    if IS_LINUX:
        found: dict[int, str] = {}
        for owners in owners_map(paths).values():
            found.update(owners)
        return sorted(found.items())
    if IS_MAC:
        return _lsof(paths)
    if not IS_WINDOWS:
        return []
    return restart_manager_owners(paths)


def per_path_supported() -> bool:
    """owners_map answers for many paths with one system query (Linux /proc, macOS lsof). On
    Windows each Restart Manager answer covers the whole batch, so callers bisect instead."""
    return IS_LINUX or IS_MAC


def owners_map(paths: list[str]) -> dict[str, list[Owner]]:
    """path -> processes that hold it open, for the paths someone holds. One system query."""
    if not paths:
        return {}
    if IS_LINUX:
        index = open_file_index(prefixes=path_prefixes(paths))
        if not index:
            return {}
        out: dict[str, list[Owner]] = {}
        for p in paths:
            key = _key(p)
            if key is not None and key in index:
                out[p] = sorted(index[key])
        return out
    if IS_MAC:
        return _lsof_map(paths)
    owners = owners_of(paths)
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
            for mpath in _mapped_paths(os.path.join(pid_dir, "maps"), prefixes):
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


def _mapped_paths(maps_file: str, prefixes: tuple[str, ...]) -> set[str]:
    """Paths of files mapped into a process (`/proc/<pid>/maps`, 6th column) under prefixes."""
    out: set[str] = set()
    try:
        with open(maps_file, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                i = line.find(" /")
                if i < 0:
                    continue
                path = line[i + 1:].rstrip("\n")
                if path.endswith(" (deleted)") or not path.startswith(prefixes):
                    continue
                out.add(path)
    except OSError:
        pass
    return out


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


def open_file_index(max_age_s: float = INDEX_TTL_S,
                    prefixes: tuple[str, ...] | None = None) -> dict[tuple[int, int], set[Owner]]:
    """scan_proc() (Linux), cached for max_age_s when unfiltered. Empty elsewhere: there, use owners_of."""
    global _INDEX
    if not IS_LINUX:
        return {}
    if prefixes is not None:
        return scan_proc(prefixes=prefixes)
    now = time.monotonic()
    with _INDEX_LOCK:
        if _INDEX is not None and now - _INDEX[0] <= max_age_s:
            return _INDEX[1]
        index = scan_proc()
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


def _run_lsof(fields: str, paths: list[str]) -> str:
    try:
        # exit code 1 just means nobody has them open
        r = subprocess.run(["lsof", "-w", "-F", fields, "--", *paths], capture_output=True, text=True,
                           errors="replace", timeout=LSOF_TIMEOUT_S, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout


def _lsof(paths: list[str]) -> list[Owner]:
    paths = [p for p in paths if os.path.lexists(p)]
    if not paths:
        return []
    return parse_lsof(_run_lsof("pc", paths))


def _lsof_map(paths: list[str]) -> dict[str, list[Owner]]:
    """One lsof run for every path. lsof reports resolved names (/private/var/... for /var/...),
    so each input is matched by its own spelling and by its realpath."""
    paths = [p for p in paths if os.path.lexists(p)]
    if not paths:
        return {}
    by_name = parse_lsof_names(_run_lsof("pcn", paths))
    if not by_name:
        return {}
    out: dict[str, list[Owner]] = {}
    for p in paths:
        hit = by_name.get(p) or by_name.get(os.path.realpath(p))
        if hit:
            out[p] = sorted(hit.items())
    return out
