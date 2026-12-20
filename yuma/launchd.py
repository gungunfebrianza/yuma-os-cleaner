"""macOS scheduling for `yuma watch --install`: one launchd agent in ~/Library/LaunchAgents.

The agent runs `yuma watch --once` every N minutes and once at login (RunAtLoad), the macOS
counterpart of the two Task Scheduler jobs on Windows. Removing it is `yuma watch --uninstall`.
"""
import os
import plistlib
import subprocess
import sys
from pathlib import Path

LABEL = "local.yuma.watch"


def plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def build_plist(minutes: int, python: str, log_dir: Path) -> dict:
    return {
        "Label": LABEL,
        "ProgramArguments": [python, "-m", "yuma", "watch", "--once"],
        "StartInterval": max(1, int(minutes)) * 60,
        "RunAtLoad": True,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "Nice": 10,
        "StandardOutPath": str(log_dir / "watch.log"),
        "StandardErrorPath": str(log_dir / "watch.log"),
    }


def _launchctl(*args: str) -> tuple[bool, str]:
    try:
        r = subprocess.run(["launchctl", *args], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def install(minutes: int, log_dir: Path) -> tuple[bool, str]:
    """Write the agent and load it, replacing an older one. (ok, message)."""
    log_dir.mkdir(parents=True, exist_ok=True)
    path = plist_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    domain = f"gui/{os.getuid()}"
    _launchctl("bootout", f"{domain}/{LABEL}")  # an older copy, if any; failing here is normal
    with open(path, "wb") as f:
        plistlib.dump(build_plist(minutes, sys.executable, log_dir), f)
    ok, msg = _launchctl("bootstrap", domain, str(path))
    return ok, f"{path} (every {minutes} min and at login)" if ok else f"launchctl bootstrap failed: {msg}"


def uninstall() -> tuple[bool, str]:
    path = plist_path()
    if not path.exists():
        return True, "not installed"
    _launchctl("bootout", f"gui/{os.getuid()}/{LABEL}")
    try:
        path.unlink()
    except OSError as e:
        return False, str(e)
    return True, "removed"
