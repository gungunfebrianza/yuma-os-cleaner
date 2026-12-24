"""Space macOS holds on its own: purgeable space and local Time Machine snapshots.

Finder and `df` disagree on a Mac. statfs (what df, shutil.disk_usage and every other tool here
report) counts only blocks that are free now. Finder counts "available for important usage",
which adds purgeable space: local Time Machine snapshots, iCloud files that can be evicted,
caches macOS will drop when something needs the room. yuma reports the difference and the
snapshots behind it, and never removes either itself: macOS thins them when space runs low,
and the commands that do it now are printed for the user to run.
"""
import ctypes
import ctypes.util
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime

_SNAP = re.compile(r"com\.apple\.TimeMachine\.(\d{4}-\d{2}-\d{2}-\d{6})(?:\.local)?")
TMUTIL_TIMEOUT_S = 10


@dataclass
class LocalSnapshot:
    name: str
    created: float | None  # from the name; None when it does not follow the usual pattern

    @property
    def date(self) -> str:
        return self.name.split(".")[-2] if self.created is None else \
            datetime.fromtimestamp(self.created).strftime("%Y-%m-%d-%H%M%S")


def parse_snapshots(text: str) -> list[LocalSnapshot]:
    """`tmutil listlocalsnapshots /` output (one name per line after a header)."""
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("com.apple."):
            continue
        m = _SNAP.search(line)
        ts = None
        if m:
            try:
                ts = datetime.strptime(m.group(1), "%Y-%m-%d-%H%M%S").timestamp()
            except ValueError:
                ts = None
        out.append(LocalSnapshot(line, ts))
    return out


def local_snapshots(volume: str = "/") -> list[LocalSnapshot] | None:
    """Local snapshots on volume, or None when tmutil cannot be asked."""
    try:
        r = subprocess.run(["tmutil", "listlocalsnapshots", volume], capture_output=True, text=True,
                           timeout=TMUTIL_TIMEOUT_S, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return parse_snapshots(r.stdout)


_CACHE: tuple[float, list[LocalSnapshot] | None] | None = None


def cached_local_snapshots(max_age_s: float = 300.0) -> list[LocalSnapshot] | None:
    global _CACHE
    now = time.monotonic()
    if _CACHE is None or now - _CACHE[0] > max_age_s:
        _CACHE = (now, local_snapshots())
    return _CACHE[1]


def _cf():
    cf = ctypes.CDLL(ctypes.util.find_library("CoreFoundation") or
                     "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    cf.CFURLCreateFromFileSystemRepresentation.restype = ctypes.c_void_p
    cf.CFURLCreateFromFileSystemRepresentation.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long,
                                                          ctypes.c_bool]
    cf.CFURLCopyResourcePropertyForKey.restype = ctypes.c_bool
    cf.CFURLCopyResourcePropertyForKey.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                                   ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]
    cf.CFNumberGetValue.restype = ctypes.c_bool
    cf.CFNumberGetValue.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    cf.CFRelease.argtypes = [ctypes.c_void_p]
    return cf


K_CFNUMBER_SINT64 = 4


def volume_capacity(path: str, key: str) -> int | None:
    """A CFURL volume resource value in bytes, e.g. kCFURLVolumeAvailableCapacityForImportantUsageKey."""
    try:
        cf = _cf()
        ckey = ctypes.c_void_p.in_dll(cf, key)
    except (OSError, ValueError, AttributeError, TypeError):
        return None
    raw = path.encode()
    url = cf.CFURLCreateFromFileSystemRepresentation(None, raw, len(raw), True)
    if not url:
        return None
    try:
        val, err = ctypes.c_void_p(), ctypes.c_void_p()
        if not cf.CFURLCopyResourcePropertyForKey(url, ckey, ctypes.byref(val), ctypes.byref(err)) or not val.value:
            if err.value:
                cf.CFRelease(err)
            return None
        n = ctypes.c_int64()
        ok = cf.CFNumberGetValue(val, K_CFNUMBER_SINT64, ctypes.byref(n))
        cf.CFRelease(val)
        return int(n.value) if ok else None
    finally:
        cf.CFRelease(url)


def purgeable(volume: str = "/") -> tuple[int | None, int | None]:
    """(available for important usage, purgeable = that minus what statfs calls free)."""
    import shutil

    important = volume_capacity(volume, "kCFURLVolumeAvailableCapacityForImportantUsageKey")
    if important is None:
        return None, None
    try:
        free = shutil.disk_usage(volume).free
    except OSError:
        return important, None
    return important, max(0, important - free)


THIN_HINT = "tmutil thinlocalsnapshots / 999999999999 4"  # ask macOS to free up to ~1 TB, urgency 4 (highest)
