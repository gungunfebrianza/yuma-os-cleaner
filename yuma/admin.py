"""Admin check: elevated (UAC) on Windows, root (sudo) on macOS."""
import ctypes
import os

from yuma.platforms import IS_WINDOWS


def is_admin() -> bool:
    if not IS_WINDOWS:
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
