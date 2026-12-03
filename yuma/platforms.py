"""Which operating system yuma runs on, and the disk volumes it reports on.

yuma runs on Windows and macOS from one codebase. Code that differs per OS asks this module
instead of testing sys.platform itself, and commands that only make sense on one OS call
require() so the other one gets a clear message instead of a crash.
"""
import os
import string
import sys

from yuma._win32 import DRIVE_FIXED, drive_type, logical_drive_mask

IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
SUPPORTED = IS_WINDOWS or IS_MAC
NAME = "Windows" if IS_WINDOWS else "macOS" if IS_MAC else sys.platform

# On macOS the root volume is a read-only system snapshot; user data lives on this one.
MAC_DATA_VOLUME = "/System/Volumes/Data"


def require(os_name: str, feature: str) -> None:
    """Stop with a clear message when feature needs another OS. os_name: "Windows" or "macOS"."""
    if NAME == os_name:
        return
    from yuma import out

    out.fail(f"{feature} is {os_name}-only; there is nothing for it to do on {NAME}.")


def open_in_default_app(target: str) -> None:
    """Open a file or URL the way a double-click would."""
    if IS_WINDOWS:
        os.startfile(target)  # noqa: S606 - the user asked for it
    else:
        import subprocess

        subprocess.run(["open", str(target)], check=False, timeout=15)


def logical_drives(*, fixed_only: bool = False) -> list[str]:
    """Windows drive roots via GetLogicalDrives() bitmask so disconnected network shares
    and empty letters are never probed via slow os.path.isdir()."""
    if not IS_WINDOWS:
        return []
    try:
        mask = logical_drive_mask()
    except OSError:
        return [f"{c}:\\" for c in string.ascii_uppercase if os.path.isdir(f"{c}:\\")]
    out = []
    for i, letter in enumerate(string.ascii_uppercase):
        if not (mask & (1 << i)):
            continue
        root = f"{letter}:\\"
        if fixed_only:
            try:
                if drive_type(root) != DRIVE_FIXED:
                    continue
            except OSError:
                pass
        out.append(root)
    return out


def volumes() -> list[str]:
    """Roots of the mounted volumes worth reporting: C:\\, D:\\ ... on Windows; / and the
    volumes mounted under /Volumes on macOS (the startup disk itself is skipped there, it is /)."""
    if IS_WINDOWS:
        return logical_drives(fixed_only=False)
    found = ["/"]
    try:
        with os.scandir("/Volumes") as it:
            for e in it:
                if e.is_dir(follow_symlinks=False) and os.path.ismount(e.path):
                    found.append(e.path)
    except OSError:
        pass
    return found


def volume_of(path: str) -> str:
    """Root of the volume holding path: C:\\ on Windows, / or /Volumes/<name> on macOS."""
    if IS_WINDOWS:
        drive = os.path.splitdrive(os.path.abspath(path))[0]
        return (drive.upper() if drive else os.environ.get("SystemDrive", "C:").upper()) + "\\"
    real = os.path.realpath(path)
    for v in volumes()[1:]:
        if real == v or real.startswith(v + "/"):
            return v
    return "/"


def volume_label(root: str) -> str:
    """Short name for a volume root: C: on Windows, the mount path on macOS."""
    if IS_WINDOWS:
        return root.rstrip("\\/").upper()
    return root


def system_volume() -> str:
    """The volume the OS boots from."""
    if IS_WINDOWS:
        return os.environ.get("SystemDrive", "C:").upper() + "\\"
    return "/"


def walk_root(volume: str) -> str:
    """Where a full walk of a volume starts. On macOS / is the sealed system snapshot plus
    firmlinks into the data volume, so walking it would count user data twice: walk the data
    volume instead."""
    if IS_MAC and volume == "/" and os.path.isdir(MAC_DATA_VOLUME):
        return MAC_DATA_VOLUME
    return volume
