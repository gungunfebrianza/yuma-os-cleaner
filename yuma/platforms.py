"""Which operating system yuma runs on, and the disk volumes it reports on.

yuma runs on Windows, macOS and Linux from one codebase. Code that differs per OS asks this module
instead of testing sys.platform itself, and commands that only make sense on one OS call
require() so the other one gets a clear message instead of a crash.
"""
import os
import string
import sys

from yuma._win32 import DRIVE_FIXED, drive_type, logical_drive_mask

IS_WINDOWS = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
IS_POSIX = IS_MAC or IS_LINUX  # macOS and Linux share most of the non-Windows code paths
SUPPORTED = IS_WINDOWS or IS_MAC or IS_LINUX
NAME = "Windows" if IS_WINDOWS else "macOS" if IS_MAC else "Linux" if IS_LINUX else sys.platform

# Real, disk-backed file systems worth reporting on Linux (not proc, sysfs, overlay, squashfs snaps...).
LINUX_DISK_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs", "reiserfs", "zfs", "bcachefs",
                           "vfat", "exfat", "ntfs", "ntfs3", "fuseblk", "hfsplus", "apfs"})

# On macOS the root volume is a read-only system snapshot; user data lives on this one.
MAC_DATA_VOLUME = "/System/Volumes/Data"


def io_threads(requested: int) -> int:
    """Threads worth using for a directory walk or a pool of folder measurements.

    1 on every system. With the file-system cache warm, a listing or a delete answers in
    microseconds, so the work is bound by Python code under the GIL and extra threads only fight
    over it. bench/bench_io.py measured 1 thread fastest everywhere: walk 2-5x and delete 1.2-3x
    faster than 8 threads on Linux (DGX Spark and CI), macOS and Windows CI runners.
    YUMA_IO_THREADS overrides it (for a parallel request), e.g. for a cold network share or a
    spinning disk, where parallel I/O can pay off."""
    if requested <= 1:
        return 1  # a caller that asked for a serial walk always gets one
    env = os.environ.get("YUMA_IO_THREADS")
    if env:
        try:
            return max(1, int(env))
        except ValueError:
            pass
    return 1


def require(os_name: str, feature: str) -> None:
    """Stop with a clear message when feature needs another OS. os_name: "Windows", "macOS" or "Linux"."""
    if NAME == os_name:
        return
    from yuma import out

    out.fail(f"{feature} is {os_name}-only; there is nothing for it to do on {NAME}.")


def open_in_default_app(target: str) -> None:
    """Open a file or URL the way a double-click would (non-blocking so servers can enter accept())."""
    if IS_WINDOWS:
        os.startfile(target)  # noqa: S606 - the user asked for it
    else:
        import subprocess

        opener = "open" if IS_MAC else "xdg-open"
        try:
            subprocess.Popen([opener, str(target)], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True)
        except OSError:
            pass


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


def _linux_mounts(mounts_file: str = "/proc/self/mounts") -> list[str]:
    """Mount points of disk-backed file systems, / first, each block device once (bind mounts
    and btrfs subvolumes of the same device are the same free space)."""
    found, devices = ["/"], set()
    try:
        with open(mounts_file, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return found
    parsed: list[tuple[str, str]] = []
    for line in lines:
        parts = line.split()
        if len(parts) < 3 or parts[2] not in LINUX_DISK_FS:
            continue
        dev = parts[0]
        mnt = parts[1].replace("\\040", " ").replace("\\011", "\t").replace("\\134", "\\")
        parsed.append((dev, mnt))
        if mnt == "/":
            devices.add(dev)
    for dev, mnt in parsed:
        if mnt == "/":
            continue
        if mnt == "/boot" or mnt.startswith(("/boot/", "/snap/", "/var/snap/", "/proc/", "/sys/", "/run/credentials/")):
            continue
        if dev in devices or mnt in found:
            continue
        devices.add(dev)
        found.append(mnt)
    return found


_VOLS_CACHE: tuple[float, list[str]] | None = None
_VOLS_TTL_S = 15.0


def volumes(*, fresh: bool = False) -> list[str]:
    """Roots of the mounted volumes worth reporting: C:\\, D:\\ ... on Windows; / and the
    volumes mounted under /Volumes on macOS (the startup disk itself is skipped there, it is /);
    / and the other disk-backed mounts on Linux. Cached briefly to avoid repeated /proc/mounts reads."""
    global _VOLS_CACHE
    import time

    now = time.monotonic()
    if not fresh and _VOLS_CACHE is not None and now - _VOLS_CACHE[0] < _VOLS_TTL_S:
        return list(_VOLS_CACHE[1])
    if IS_WINDOWS:
        res = logical_drives(fixed_only=False)
    elif IS_LINUX:
        res = _linux_mounts()
    else:
        res = ["/"]
        try:
            with os.scandir("/Volumes") as it:
                for e in it:
                    if e.is_dir(follow_symlinks=False) and os.path.ismount(e.path):
                        res.append(e.path)
        except OSError:
            pass
    _VOLS_CACHE = (now, res)
    return list(res)


def same_space(a: tuple[int, int], b: tuple[int, int], slack: int = 512 * 1024**2) -> bool:
    """(total, free) pairs that are one pool of space: APFS volumes of one container (/, /Volumes/Recovery)
    report the same total and, a few writes apart, the same free space."""
    return a[0] == b[0] and abs(a[1] - b[1]) <= slack


def volume_of(path: str) -> str:
    """Root of the volume holding path: C:\\ on Windows, / or /Volumes/<name> on macOS."""
    if IS_WINDOWS:
        drive = os.path.splitdrive(os.path.abspath(path))[0]
        return (drive.upper() if drive else os.environ.get("SystemDrive", "C:").upper()) + "\\"
    real = os.path.realpath(path)
    best = "/"
    for v in volumes()[1:]:  # the longest mount point that contains path wins (nested mounts)
        if (real == v or real.startswith(v.rstrip("/") + "/")) and len(v) > len(best):
            best = v
    return best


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
