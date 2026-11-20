"""Directory links for tests: a junction on Windows (what yuma meets in %TEMP%), a symlink on macOS.
Either way yuma must skip it, never follow it."""
import os
import subprocess
import sys


def make_dir_link(link, target) -> bool:
    """True when the link was created."""
    if sys.platform == "win32":
        r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, text=True)
        return r.returncode == 0
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        return False
