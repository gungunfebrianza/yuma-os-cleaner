"""Who holds a file open? Windows Restart Manager (rstrtmgr) or, on macOS, lsof."""
import ctypes
import os
import subprocess

from yuma.platforms import IS_MAC, IS_WINDOWS

ERROR_MORE_DATA = 234
CCH_RM_SESSION_KEY = 32
LSOF_TIMEOUT_S = 15

if IS_WINDOWS:
    from ctypes import wintypes

    class _Unique(ctypes.Structure):
        _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]

    class _Info(ctypes.Structure):
        _fields_ = [("Process", _Unique), ("strAppName", wintypes.WCHAR * 256),
                    ("strServiceShortName", wintypes.WCHAR * 64), ("ApplicationType", ctypes.c_int),
                    ("AppStatus", wintypes.ULONG), ("TSSessionId", wintypes.DWORD), ("bRestartable", wintypes.BOOL)]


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
    rm = ctypes.windll.rstrtmgr
    session = wintypes.DWORD(0)
    key = ctypes.create_unicode_buffer(CCH_RM_SESSION_KEY + 1)
    if rm.RmStartSession(ctypes.byref(session), 0, key) != 0:
        return []
    try:
        files = (wintypes.LPCWSTR * len(paths))(*paths)
        if rm.RmRegisterResources(session, len(paths), files, 0, None, 0, None) != 0:
            return []
        needed, count, reasons = wintypes.UINT(0), wintypes.UINT(0), wintypes.DWORD(0)
        code = rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), None, ctypes.byref(reasons))
        if code == 0 or code != ERROR_MORE_DATA:
            return []
        for _ in range(3):  # the list can grow between the two calls
            count = wintypes.UINT(needed.value)
            arr = (_Info * count.value)()
            code = rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), arr, ctypes.byref(reasons))
            if code == 0:
                return [(a.Process.dwProcessId, a.strAppName) for a in arr[:count.value]]
            if code != ERROR_MORE_DATA:
                break
        return []
    except (OSError, AttributeError, ValueError):
        return []
    finally:
        rm.RmEndSession(session)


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
