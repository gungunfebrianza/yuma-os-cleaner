"""Who holds a locked file? Windows Restart Manager (rstrtmgr) lists the processes using a path."""
import ctypes
import sys
from ctypes import wintypes

ERROR_MORE_DATA = 234
CCH_RM_SESSION_KEY = 32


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
    if sys.platform != "win32" or not paths:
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
