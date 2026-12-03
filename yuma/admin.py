"""Admin check: elevated (UAC) on Windows, root (sudo) on macOS."""
import os

from yuma._win32 import is_user_admin
from yuma.platforms import IS_WINDOWS


def is_admin() -> bool:
    if not IS_WINDOWS:
        return os.geteuid() == 0
    return is_user_admin()
