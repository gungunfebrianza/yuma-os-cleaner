"""Hibernation file (hiberfil.sys) and Fast Startup.

hiberfil.sys holds the contents of RAM for Hibernate ("full" type, about 40% of RAM) or only the
kernel for Fast Startup ("reduced" type, about 20% of RAM). Windows creates, sizes and deletes it
itself, so it is never deleted as a file: the only way to change it is `powercfg`, which needs an
elevated session. When yuma is not elevated, the commands run through one UAC prompt."""
import os
import subprocess
from dataclasses import dataclass
from typing import Callable

POWER_KEY = r"SYSTEM\CurrentControlSet\Control\Power"
FAST_STARTUP_KEY = r"SYSTEM\CurrentControlSet\Control\Session Manager\Power"
FULL_PERCENT = 0.40  # Windows default HiberFileSizePercent
REDUCED_PERCENT = 0.20
POWERCFG_TIMEOUT_S = 300

# mode -> powercfg argument lists, run in order. A type change needs hibernation on first.
MODES: dict[str, list[list[str]]] = {
    "off": [["/hibernate", "off"]],
    "reduced": [["/hibernate", "on"], ["/hibernate", "/type", "reduced"]],
    "full": [["/hibernate", "on"], ["/hibernate", "/type", "full"]],
}
MODE_HELP = {
    "off": "no hiberfil.sys: no Hibernate, no Fast Startup (every boot is a cold boot)",
    "reduced": "smaller file: Fast Startup kept, Hibernate removed from the power menu",
    "full": "Windows default: Hibernate and Fast Startup",
}


@dataclass
class HiberStatus:
    enabled: bool
    file_type: str  # full | reduced | off | unknown
    fast_startup: bool  # takes effect only while hibernation is enabled
    path: str
    bytes: int
    ram_bytes: int

    def estimate(self, mode: str) -> int:
        """Expected size of hiberfil.sys after switching to mode."""
        if mode == "off":
            return 0
        if mode == self.file_type and self.bytes:
            return self.bytes
        return int(self.ram_bytes * (FULL_PERCENT if mode == "full" else REDUCED_PERCENT))


def hiberfil_path() -> str:
    return os.path.join(os.environ.get("SystemDrive", "C:") + os.sep, "hiberfil.sys")


def file_size(path: str) -> int:
    """Size from the directory entry: hiberfil.sys is held open by the kernel, so os.stat fails."""
    parent, name = os.path.split(path)
    try:
        with os.scandir(parent) as it:
            for e in it:
                if e.name.lower() == name.lower():
                    return e.stat(follow_symlinks=False).st_size
    except OSError:
        pass
    return 0


def _reg_dword(key: str, value: str) -> int | None:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
            return int(winreg.QueryValueEx(k, value)[0])
    except (OSError, ImportError, ValueError):
        return None


def _ram_bytes() -> int:
    import psutil
    return psutil.virtual_memory().total


def status(path: str | None = None, *, reg: Callable[[str, str], int | None] = _reg_dword,
           ram_bytes: int | None = None) -> HiberStatus:
    path = path or hiberfil_path()
    size = file_size(path)
    ram = ram_bytes if ram_bytes is not None else _ram_bytes()
    he = reg(POWER_KEY, "HibernateEnabled")
    enabled = bool(he) if he is not None else size > 0
    ftype = {1: "reduced", 2: "full"}.get(reg(POWER_KEY, "HiberFileType") or 0)
    if not enabled:
        ftype = "off"
    elif ftype is None:  # value missing on many installs: tell from the size
        ftype = ("reduced" if size < ram * (FULL_PERCENT + REDUCED_PERCENT) / 2 else "full") if size and ram else "unknown"
    fs = reg(FAST_STARTUP_KEY, "HiberbootEnabled")
    return HiberStatus(enabled, ftype, enabled and bool(fs if fs is not None else 1), path, size, ram)


def _cmdline(mode: str) -> str:
    return " && ".join("powercfg " + " ".join(args) for args in MODES[mode])


def apply(mode: str, *, admin: bool, run: Callable = subprocess.run) -> tuple[bool, str]:
    """Switch hibernation to mode. Elevated: runs powercfg directly. Otherwise one UAC prompt runs the
    same commands; its output is not visible, so the caller re-reads status() to see what changed."""
    if mode not in MODES:
        raise ValueError(f"Unknown mode {mode!r}. Use one of: {', '.join(MODES)}")
    try:
        cflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if admin:
            for args in MODES[mode]:
                proc = run(["powercfg", *args], capture_output=True, text=True, errors="replace",
                           stdin=subprocess.DEVNULL, timeout=POWERCFG_TIMEOUT_S, creationflags=cflags)
                if proc.returncode != 0:
                    out = (proc.stdout + proc.stderr).strip().splitlines()
                    return False, f"powercfg {' '.join(args)}: exit {proc.returncode}" + (f": {out[-1]}" if out else "")
            return True, _cmdline(mode)
        ps = (f"$ErrorActionPreference = 'Stop'; "
              f"$p = Start-Process cmd -ArgumentList '/c {_cmdline(mode)}' -Verb RunAs -Wait -PassThru "
              f"-WindowStyle Hidden; if (-not $p) {{ exit 1 }}; exit $p.ExitCode")
        proc = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True,
                   text=True, errors="replace", stdin=subprocess.DEVNULL, timeout=POWERCFG_TIMEOUT_S,
                   creationflags=cflags)
        if proc.returncode != 0:
            err = [ln.strip() for ln in proc.stderr.splitlines() if ln.strip()]
            canceled = any("canceled by the user" in ln.lower() for ln in err)
            return False, "UAC prompt declined" if canceled else f"exit {proc.returncode}" + (f": {err[0]}" if err else "")
        return True, _cmdline(mode) + " (elevated)"
    except subprocess.TimeoutExpired:
        return False, f"timed out after {POWERCFG_TIMEOUT_S}s"
    except OSError as e:
        return False, str(e)
