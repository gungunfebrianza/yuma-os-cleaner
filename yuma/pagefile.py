"""The page file (pagefile.sys): where it is, how big, how much of it is used, what a smaller one
would give back. Show and suggest only: a page file too small for the load makes programs crash
when memory runs out, and changing it needs administrator rights and a restart.
"""
import json
import os
import string
import subprocess
from dataclasses import dataclass, field

from yuma.platforms import IS_MAC

MIN_SUGGEST = 4 * 1024**3
MAC_VM_DIR = "/private/var/vm"
MB = 1024**2

PS_QUERY = (
    "$cs = Get-CimInstance Win32_ComputerSystem; "
    "$u = @(Get-CimInstance Win32_PageFileUsage | Select-Object Name, AllocatedBaseSize, CurrentUsage, PeakUsage); "
    "@{auto = $cs.AutomaticManagedPagefile; usage = $u} | ConvertTo-Json -Compress -Depth 3"
)

HOW_TO = [
    "Settings: run SystemPropertiesPerformance.exe > Advanced > Virtual memory > Change, untick "
    "'Automatically manage', pick the drive, Custom size.",
    "PowerShell (as administrator), sizes in MB:",
    "  Set-CimInstance -InputObject (Get-CimInstance Win32_ComputerSystem) -Property @{AutomaticManagedPagefile=$false}",
    "  Get-CimInstance Win32_PageFileSetting | Set-CimInstance -Property @{InitialSize=<MB>; MaximumSize=<MB>}",
    "Restart for it to take effect. Undo: tick 'Automatically manage' again.",
]


@dataclass
class PageFile:
    path: str
    bytes: int  # size on disk
    allocated: int = 0  # what Windows reports as allocated
    used: int = 0
    peak: int = 0  # since boot


@dataclass
class PageInfo:
    auto: bool | None
    files: list[PageFile] = field(default_factory=list)
    ram: int = 0

    def suggestion(self) -> tuple[int, int] | None:
        """(suggested size, bytes it would give back) when the files are much bigger than the
        peak use since boot, else None. Peak since boot is a short history: the suggestion keeps
        twice that, and at least 4 GB."""
        total = sum(f.bytes for f in self.files)
        peak = sum(f.peak for f in self.files)
        size = max(MIN_SUGGEST, 2 * peak)
        if total - size < 2 * 1024**3:
            return None
        return size, total - size


def _sys_files(names=("pagefile.sys",)) -> list[tuple[str, int]]:
    """(path, size) of files in drive roots, read from the directory entry: the file itself is
    always open by the system and cannot be opened to stat. On macOS: the swap files and the
    sleep image in /private/var/vm (names is ignored there)."""
    out = []
    if IS_MAC:
        try:
            with os.scandir(MAC_VM_DIR) as it:
                for e in it:
                    if e.name.startswith(("swapfile", "sleepimage")):
                        try:
                            out.append((e.path, e.stat(follow_symlinks=False).st_size))
                        except OSError:
                            pass
        except OSError:
            pass
        return out
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if not os.path.isdir(root):
            continue
        try:
            with os.scandir(root) as it:
                for e in it:
                    if e.name.lower() in names:
                        try:
                            out.append((e.path, e.stat(follow_symlinks=False).st_size))
                        except OSError:
                            pass
        except OSError:
            continue
    return out


def _query() -> dict:
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-Command", PS_QUERY], capture_output=True, text=True,
                           timeout=60, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return json.loads(r.stdout or "{}")
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


def info(query=_query, files=_sys_files) -> PageInfo:
    import psutil

    q = query()
    usage = {u.get("Name", "").lower(): u for u in q.get("usage") or [] if isinstance(u, dict)}
    pi = PageInfo(auto=q.get("auto"), ram=psutil.virtual_memory().total)
    for path, size in files():
        u = usage.get(path.lower(), {})
        pi.files.append(PageFile(path, size, (u.get("AllocatedBaseSize") or 0) * MB,
                                 (u.get("CurrentUsage") or 0) * MB, (u.get("PeakUsage") or 0) * MB))
    return pi
