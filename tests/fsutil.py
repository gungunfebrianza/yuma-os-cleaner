"""File-system helpers that behave the same on Windows and macOS in tests."""
import os
import stat
import subprocess
import sys
from contextlib import contextmanager


def make_dir_link(link, target) -> bool:
    """A junction on Windows (what yuma meets in %TEMP%), a symlink on macOS. Either way yuma must
    skip it, never follow it. True when the link was created."""
    if sys.platform == "win32":
        r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
        return r.returncode == 0
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        return False


@contextmanager
def held(*paths):
    """Files that cannot be deleted while inside the block. Windows: kept open (Python opens without
    FILE_SHARE_DELETE). macOS: an open file can still be deleted there, so the user-immutable flag
    (chflags uchg), which is how files really end up undeletable on a Mac. Linux: kept open; yuma
    finds the open file in /proc and leaves it."""
    if sys.platform == "darwin" and not hasattr(os, "chflags"):
        import pytest  # a fake Mac (tests/fake_macos.py) on Linux: neither way to lock a file applies

        pytest.skip("cannot hold a file on a simulated Mac")
    if hasattr(os, "chflags"):
        for p in paths:
            os.chflags(p, stat.UF_IMMUTABLE)
        try:
            yield
        finally:
            for p in paths:
                os.chflags(p, 0)
        return
    handles = [open(p, "rb") for p in paths]
    try:
        yield
    finally:
        for h in handles:
            h.close()
