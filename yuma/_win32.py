"""Centralized, explicitly typed Win32 ctypes bindings (isolated WinDLL instances).

Every Windows API call here declares explicit `argtypes` and `restype` so 64-bit HANDLE,
HWND, and PDWORD_PTR arguments are never truncated or mis-sized on x64 Windows.
"""
import ctypes
import sys

IS_WIN32 = sys.platform == "win32"

if IS_WIN32:
    from ctypes import wintypes

    class _LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

    class _PERFORMANCE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("CommitTotal", ctypes.c_size_t),
            ("CommitLimit", ctypes.c_size_t),
            ("CommitPeak", ctypes.c_size_t),
            ("PhysicalTotal", ctypes.c_size_t),
            ("PhysicalAvailable", ctypes.c_size_t),
            ("SystemCache", ctypes.c_size_t),
            ("KernelTotal", ctypes.c_size_t),
            ("KernelPaged", ctypes.c_size_t),
            ("KernelNonpaged", ctypes.c_size_t),
            ("PageSize", ctypes.c_size_t),
            ("HandleCount", wintypes.DWORD),
            ("ProcessCount", wintypes.DWORD),
            ("ThreadCount", wintypes.DWORD),
        ]

    class _RM_UNIQUE_PROCESS(ctypes.Structure):
        _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]

    class _RM_PROCESS_INFO(ctypes.Structure):
        _fields_ = [
            ("Process", _RM_UNIQUE_PROCESS),
            ("strAppName", wintypes.WCHAR * 256),
            ("strServiceShortName", wintypes.WCHAR * 64),
            ("ApplicationType", ctypes.c_int),
            ("AppStatus", wintypes.ULONG),
            ("TSSessionId", wintypes.DWORD),
            ("bRestartable", wintypes.BOOL),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetConsoleMode.restype = wintypes.BOOL
    _k32.GetLogicalDrives.argtypes = []
    _k32.GetLogicalDrives.restype = wintypes.DWORD
    _k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    _k32.GetDriveTypeW.restype = wintypes.UINT
    _k32.GetTickCount.argtypes = []
    _k32.GetTickCount.restype = wintypes.DWORD
    _k32.GetCompressedFileSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetCompressedFileSizeW.restype = wintypes.DWORD

    _u32 = ctypes.WinDLL("user32", use_last_error=True)
    _u32.GetLastInputInfo.argtypes = [ctypes.POINTER(_LASTINPUTINFO)]
    _u32.GetLastInputInfo.restype = wintypes.BOOL
    _u32.SendMessageTimeoutW.argtypes = [
        wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPCWSTR,
        wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t),
    ]
    _u32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
    _ENUM_PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    _u32.EnumWindows.argtypes = [_ENUM_PROC, wintypes.LPARAM]
    _u32.EnumWindows.restype = wintypes.BOOL
    _u32.IsWindowVisible.argtypes = [wintypes.HWND]
    _u32.IsWindowVisible.restype = wintypes.BOOL
    _u32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    _u32.GetWindowTextLengthW.restype = ctypes.c_int
    _u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    _u32.GetWindowThreadProcessId.restype = wintypes.DWORD

    _s32 = ctypes.WinDLL("shell32", use_last_error=True)
    _s32.IsUserAnAdmin.argtypes = []
    _s32.IsUserAnAdmin.restype = wintypes.BOOL

    _psapi = ctypes.WinDLL("psapi", use_last_error=True)
    _psapi.GetPerformanceInfo.argtypes = [ctypes.POINTER(_PERFORMANCE_INFORMATION), wintypes.DWORD]
    _psapi.GetPerformanceInfo.restype = wintypes.BOOL

    _rm = None
    try:
        _rm = ctypes.WinDLL("rstrtmgr", use_last_error=True)
        _rm.RmStartSession.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.LPWSTR]
        _rm.RmStartSession.restype = wintypes.DWORD
        _rm.RmRegisterResources.argtypes = [
            wintypes.DWORD, wintypes.UINT, ctypes.POINTER(wintypes.LPCWSTR),
            wintypes.UINT, ctypes.c_void_p, wintypes.UINT, ctypes.c_void_p,
        ]
        _rm.RmRegisterResources.restype = wintypes.DWORD
        _rm.RmGetList.argtypes = [
            wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
            ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
        ]
        _rm.RmGetList.restype = wintypes.DWORD
        _rm.RmEndSession.argtypes = [wintypes.DWORD]
        _rm.RmEndSession.restype = wintypes.DWORD
    except OSError:
        _rm = None

INVALID_FILE_SIZE = 0xFFFFFFFF
ERROR_MORE_DATA = 234
CCH_RM_SESSION_KEY = 32
DRIVE_FIXED = 3


def is_user_admin() -> bool:
    if not IS_WIN32:
        return False
    try:
        return bool(_s32.IsUserAnAdmin())
    except OSError:
        return False


def is_console_handle(handle: int) -> bool:
    if not IS_WIN32:
        return False
    mode = wintypes.DWORD(0)
    try:
        return bool(_k32.GetConsoleMode(wintypes.HANDLE(handle), ctypes.byref(mode)))
    except (OSError, OverflowError):
        return False


def logical_drive_mask() -> int:
    if not IS_WIN32:
        return 0
    return int(_k32.GetLogicalDrives())


def drive_type(root: str) -> int:
    if not IS_WIN32:
        return 0
    return int(_k32.GetDriveTypeW(root))


def compressed_file_size(path: str) -> int | None:
    if not IS_WIN32:
        return None
    high = wintypes.DWORD(0)
    ctypes.set_last_error(0)
    low = _k32.GetCompressedFileSizeW(path, ctypes.byref(high))
    if low == INVALID_FILE_SIZE and ctypes.get_last_error() != 0:
        return None
    return (high.value << 32) | low


def last_input_ticks() -> tuple[int, int] | None:
    """Return (now_tick, last_input_tick) as unsigned 32-bit integers, or None on failure."""
    if not IS_WIN32:
        return None
    info = _LASTINPUTINFO(ctypes.sizeof(_LASTINPUTINFO), 0)
    if not _u32.GetLastInputInfo(ctypes.byref(info)):
        return None
    return int(_k32.GetTickCount()), int(info.dwTime)


def performance_info() -> dict[str, int]:
    if not IS_WIN32:
        return {}
    pi = _PERFORMANCE_INFORMATION()
    pi.cb = ctypes.sizeof(pi)
    try:
        if not _psapi.GetPerformanceInfo(ctypes.byref(pi), pi.cb):
            return {}
    except OSError:
        return {}
    ps = pi.PageSize
    return {
        "commit_total": pi.CommitTotal * ps,
        "commit_limit": pi.CommitLimit * ps,
        "nonpaged": pi.KernelNonpaged * ps,
        "paged": pi.KernelPaged * ps,
    }


def broadcast_environment(timeout_ms: int = 5000) -> None:
    if not IS_WIN32:
        return
    try:
        result = ctypes.c_size_t(0)
        _u32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, timeout_ms, ctypes.byref(result))
    except OSError:
        pass


def visible_window_pids() -> set[int]:
    if not IS_WIN32:
        return set()
    pids: set[int] = set()

    def cb(hwnd, _lparam):
        if _u32.IsWindowVisible(hwnd) and _u32.GetWindowTextLengthW(hwnd) > 0:
            pid = wintypes.DWORD(0)
            _u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            pids.add(pid.value)
        return True

    try:
        _u32.EnumWindows(_ENUM_PROC(cb), 0)
    except OSError:
        return set()
    return pids


def restart_manager_owners(paths: list[str]) -> list[tuple[int, str]]:
    if not IS_WIN32 or _rm is None or not paths:
        return []
    session = wintypes.DWORD(0)
    key = ctypes.create_unicode_buffer(CCH_RM_SESSION_KEY + 1)
    if _rm.RmStartSession(ctypes.byref(session), 0, key) != 0:
        return []
    try:
        files = (wintypes.LPCWSTR * len(paths))(*paths)
        if _rm.RmRegisterResources(session, len(paths), files, 0, None, 0, None) != 0:
            return []
        needed, count, reasons = wintypes.UINT(0), wintypes.UINT(0), wintypes.DWORD(0)
        code = _rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), None, ctypes.byref(reasons))
        if code == 0 or code != ERROR_MORE_DATA:
            return []
        for _ in range(3):
            count = wintypes.UINT(needed.value)
            arr = (_RM_PROCESS_INFO * count.value)()
            code = _rm.RmGetList(session, ctypes.byref(needed), ctypes.byref(count), arr, ctypes.byref(reasons))
            if code == 0:
                return [(a.Process.dwProcessId, a.strAppName) for a in arr[:count.value]]
            if code != ERROR_MORE_DATA:
                break
        return []
    except (OSError, ValueError):
        return []
    finally:
        _rm.RmEndSession(session)
