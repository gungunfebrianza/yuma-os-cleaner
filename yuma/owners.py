"""Who holds a file open? Windows Restart Manager (rstrtmgr) or, on macOS, lsof."""
import os
import subprocess

from yuma._win32 import restart_manager_owners
from yuma.platforms import IS_MAC, IS_WINDOWS

LSOF_TIMEOUT_S = 15


def owners_of(path: str | list[str]) -> list[tuple[int, str]]:
    """(pid, app name) of processes that have `path` (or any of a list of paths) open. Empty when
    none, or on any failure (best effort: a missing answer must never break a report)."""
    paths = [path] if isinstance(path, str) else list(path)
    if not paths:
        return []
    if IS_MAC:
        return _lsof(paths)
    if not IS_WINDOWS:
        return []
    return restart_manager_owners(paths)


def parse_lsof(text: str) -> list[tuple[int, str]]:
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


def _lsof(paths: list[str]) -> list[tuple[int, str]]:
    paths = [p for p in paths if os.path.lexists(p)]
    if not paths:
        return []
    try:
        # exit code 1 just means nobody has them open
        r = subprocess.run(["lsof", "-w", "-F", "pc", "--", *paths], capture_output=True, text=True,
                           errors="replace", timeout=LSOF_TIMEOUT_S, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return []
    return parse_lsof(r.stdout)
