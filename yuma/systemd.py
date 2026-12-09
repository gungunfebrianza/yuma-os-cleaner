"""Linux scheduling for `yuma watch --install`: a systemd user service plus timer.

The timer runs `yuma watch --once` every N minutes and shortly after login (OnStartupSec), the
Linux counterpart of the launchd agent on macOS and the two Task Scheduler jobs on Windows.
Removing it is `yuma watch --uninstall`. User units need no root and stop when the user's
session manager does.
"""
import os
import subprocess
import sys
from pathlib import Path

UNIT = "yuma-watch"


def unit_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base and os.path.isabs(base) else Path.home() / ".config"
    return root / "systemd" / "user"


def _quote(arg: str) -> str:
    """One ExecStart word: systemd splits on spaces and honours double quotes and backslashes."""
    if arg and not any(c in arg for c in ' \t"\'\\$%;'):
        return arg
    return '"' + arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def build_units(minutes: int, python: str, log_dir: Path) -> tuple[str, str]:
    """(service text, timer text)."""
    minutes = max(1, int(minutes))
    cmd = " ".join(_quote(a) for a in (python, "-m", "yuma", "watch", "--once"))
    log = str(log_dir / "watch.log")
    service = (
        "[Unit]\n"
        "Description=yuma watch tick (temp growth, leaks, safe cleanup)\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={cmd}\n"
        f"StandardOutput=append:{log}\n"
        f"StandardError=append:{log}\n"
        "Nice=10\n"
        "IOSchedulingClass=idle\n"
    )
    timer = (
        "[Unit]\n"
        f"Description=Run yuma watch every {minutes} min and after login\n\n"
        "[Timer]\n"
        "OnStartupSec=2min\n"
        f"OnUnitActiveSec={minutes}min\n"
        "AccuracySec=1min\n"
        "Persistent=false\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service, timer


def _systemctl(*args: str) -> tuple[bool, str]:
    try:
        r = subprocess.run(["systemctl", "--user", *args], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def install(minutes: int, log_dir: Path) -> tuple[bool, str]:
    """Write both units and enable the timer, replacing an older copy. (ok, message)."""
    from yuma.fsio import atomic_write_text

    log_dir.mkdir(parents=True, exist_ok=True)
    d = unit_dir()
    service, timer = build_units(minutes, sys.executable, log_dir)
    atomic_write_text(d / f"{UNIT}.service", service)
    atomic_write_text(d / f"{UNIT}.timer", timer)
    ok, msg = _systemctl("daemon-reload")
    if ok:
        ok, msg = _systemctl("enable", "--now", f"{UNIT}.timer")
    where = d / f"{UNIT}.timer"
    return ok, f"{where} (every {minutes} min and after login)" if ok else f"systemctl --user failed: {msg}"


def uninstall() -> tuple[bool, str]:
    d = unit_dir()
    paths = [d / f"{UNIT}.timer", d / f"{UNIT}.service"]
    if not any(p.exists() for p in paths):
        return True, "not installed"
    _systemctl("disable", "--now", f"{UNIT}.timer")
    for p in paths:
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        except OSError as e:
            return False, str(e)
    _systemctl("daemon-reload")
    return True, "removed"
