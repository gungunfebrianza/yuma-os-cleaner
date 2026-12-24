"""What changed on a Mac lately, from the FSEvents history instead of walking the whole disk.

fseventsd keeps a persistent log of which folders changed on each volume. Replaying it from an
event id gives every folder written to since then, in about a second, where `yuma recent` used to
walk the entire data volume (minutes). The folders it names are then listed one level deep for
files written inside the window; a folder flagged "must scan subdirs" (events were coalesced or
dropped) is walked whole, so nothing is missed.

The replay starts from an event id, not a time. macOS has a call to look one up by time
(FSEventsGetLastEventIdForDeviceBeforeTime), but on APFS it answers 0, which replays all of
history. So yuma bookmarks the current event id with the time, at most every BOOKMARK_EVERY_S,
whenever `status`, `recent` or a `watch` tick runs, and `recent --hours H` starts from the last
bookmark at least H hours old. Without one (yuma has not run on this Mac for that long yet) it
walks, as before.
"""
import ctypes
import ctypes.util
import json
import sys
import threading
import time

BOOKMARK_EVERY_S = 600.0
KEEP_DAYS = 30
MAX_BOOKMARKS = 3000
REPLAY_TIMEOUT_S = 300.0
_META_KEY = "fsevents_bookmarks"

# FSEventStreamCreateFlags / FSEventStreamEventFlags (CoreServices/FSEvents.h)
_CREATE_NO_DEFER = 0x2
_EV_MUST_SCAN_SUBDIRS = 0x1
_EV_USER_DROPPED = 0x2
_EV_KERNEL_DROPPED = 0x4
_EV_HISTORY_DONE = 0x10
_EV_ROOT_CHANGED = 0x20
_UTF8 = 0x08000100

_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                             ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint64))
_libs = None


def _load():
    global _libs
    if _libs is not None:
        return _libs or None
    if sys.platform != "darwin":
        _libs = False
        return None
    try:
        cs = ctypes.CDLL(ctypes.util.find_library("CoreServices")
                         or "/System/Library/Frameworks/CoreServices.framework/CoreServices")
        cf = ctypes.CDLL(ctypes.util.find_library("CoreFoundation")
                         or "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        libc = ctypes.CDLL(None)
        cs.FSEventsGetCurrentEventId.restype = ctypes.c_uint64
        cs.FSEventsGetCurrentEventId.argtypes = []
        cs.FSEventStreamCreate.restype = ctypes.c_void_p
        cs.FSEventStreamCreate.argtypes = [ctypes.c_void_p, _CALLBACK, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.c_uint64, ctypes.c_double, ctypes.c_uint32]
        cs.FSEventStreamSetDispatchQueue.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cs.FSEventStreamSetDispatchQueue.restype = None
        cs.FSEventStreamStart.argtypes = [ctypes.c_void_p]
        cs.FSEventStreamStart.restype = ctypes.c_bool
        for name in ("FSEventStreamStop", "FSEventStreamInvalidate", "FSEventStreamRelease"):
            getattr(cs, name).argtypes = [ctypes.c_void_p]
            getattr(cs, name).restype = None
        libc.dispatch_queue_create.restype = ctypes.c_void_p
        libc.dispatch_queue_create.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        libc.dispatch_release.argtypes = [ctypes.c_void_p]
        libc.dispatch_release.restype = None
        cf.CFStringCreateWithCString.restype = ctypes.c_void_p
        cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        cf.CFArrayCreate.restype = ctypes.c_void_p
        cf.CFArrayCreate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_long, ctypes.c_void_p]
        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cf.CFRelease.restype = None
        callbacks = ctypes.c_void_p.in_dll(cf, "kCFTypeArrayCallBacks")
    except (OSError, AttributeError, TypeError, ValueError):
        _libs = False
        return None
    _libs = (cs, cf, libc, callbacks)
    return _libs


def available() -> bool:
    return _load() is not None


def current_id() -> int | None:
    libs = _load()
    return int(libs[0].FSEventsGetCurrentEventId()) if libs else None


def bookmark(store, now: float | None = None) -> bool:
    """Remember (now, current event id). Cheap; skipped when the last one is recent. True when added."""
    eid = current_id()
    if eid is None:
        return False
    now = now if now is not None else time.time()
    try:
        marks = json.loads(store.meta_get(_META_KEY) or "[]")
    except (ValueError, TypeError):
        marks = []
    marks = [m for m in marks if isinstance(m, list) and len(m) == 2]
    if marks and now - marks[-1][0] < BOOKMARK_EVERY_S:
        return False
    marks.append([round(now), eid])
    cutoff = now - KEEP_DAYS * 86400
    marks = [m for m in marks if m[0] >= cutoff][-MAX_BOOKMARKS:]
    store.meta_set(_META_KEY, json.dumps(marks, separators=(",", ":")))
    return True


def id_before(store, ts: float) -> tuple[float, int] | None:
    """The newest bookmark taken at or before ts: (its time, its event id)."""
    try:
        marks = json.loads(store.meta_get(_META_KEY) or "[]")
    except (ValueError, TypeError):
        return None
    best = None
    for m in marks:
        if isinstance(m, list) and len(m) == 2 and m[0] <= ts and (best is None or m[0] > best[0]):
            best = (float(m[0]), int(m[1]))
    return best


def changed_dirs(path: str, since_id: int, timeout_s: float = REPLAY_TIMEOUT_S) -> tuple[set[str], set[str]]:
    """(folders changed since since_id, folders to walk whole) under path, from the FSEvents history.
    OSError when the history cannot be replayed to its end (then the caller walks)."""
    libs = _load()
    if libs is None:
        raise OSError("FSEvents unavailable")
    cs, cf, libc, callbacks = libs
    dirs: set[str] = set()
    deep: set[str] = set()
    done = threading.Event()
    broken: list[str] = []

    def on_events(_stream, _info, num, paths, flags, _ids):
        try:
            arr = ctypes.cast(paths, ctypes.POINTER(ctypes.c_char_p))
            for i in range(num):
                f = flags[i]
                if f & _EV_HISTORY_DONE:
                    done.set()
                    continue
                if f & _EV_ROOT_CHANGED:
                    broken.append("the watched folder itself changed")
                    done.set()
                    continue
                p = arr[i].decode("utf-8", "surrogateescape").rstrip("/") or "/"
                if f & (_EV_MUST_SCAN_SUBDIRS | _EV_USER_DROPPED | _EV_KERNEL_DROPPED):
                    deep.add(p)
                else:
                    dirs.add(p)
        except Exception as e:  # noqa: BLE001 - an exception must not cross into C
            broken.append(str(e))
            done.set()

    callback = _CALLBACK(on_events)  # kept alive until the stream is released
    s = cf.CFStringCreateWithCString(None, path.encode("utf-8", "surrogateescape"), _UTF8)
    holder = (ctypes.c_void_p * 1)(s)
    paths = cf.CFArrayCreate(None, holder, 1, ctypes.addressof(callbacks))
    cf.CFRelease(s)
    stream = cs.FSEventStreamCreate(None, callback, None, paths, since_id, 0.0, _CREATE_NO_DEFER)
    cf.CFRelease(paths)
    if not stream:
        raise OSError("FSEventStreamCreate failed")
    queue = libc.dispatch_queue_create(b"yuma.fsevents", None)
    try:
        cs.FSEventStreamSetDispatchQueue(stream, queue)
        if not cs.FSEventStreamStart(stream):
            raise OSError("FSEventStreamStart failed")
        finished = done.wait(timeout_s)
        cs.FSEventStreamStop(stream)
    finally:
        cs.FSEventStreamInvalidate(stream)
        cs.FSEventStreamRelease(stream)
        if queue:
            libc.dispatch_release(queue)
    del callback
    if broken:
        raise OSError("FSEvents replay failed: " + broken[0])
    if not finished:
        raise OSError(f"FSEvents replay did not finish within {timeout_s:.0f} s")
    return dirs, deep
