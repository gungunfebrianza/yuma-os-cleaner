"""What was written on a drive in the last N hours, and where.

Three ways to find it:
  journal  the NTFS change journal (USN). Seconds even on millions of files, lists real writes,
           needs administrator rights.
  fsevents macOS: the FSEvents history names the folders written to since a bookmark yuma took
           (see fsevents.py); only those are listed. Seconds instead of a walk of the whole disk.
  walk     every folder of the drive, in parallel (work-stealing directory queue). Works
           unelevated, takes minutes on a big drive. The only way on macOS, where it walks the
           data volume and stays on it.

A file created inside the window is "new": its whole size is growth. One that only changed
("modified") is reported at its size, which is not growth: a 1 GB database that got one row is
still 1 GB. pagefile.sys, hiberfil.sys and swapfile.sys are labelled, since Windows touches them
at every boot without them growing.
"""
import ctypes
import os
import queue
import stat as statmod
import struct
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from yuma.cleaner import (FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, disk_size,
                          is_reparse_point)
from yuma.platforms import IS_WINDOWS, io_threads, walk_root

SYSTEM_FILES = {"pagefile.sys": "page file (virtual memory)", "hiberfil.sys": "hibernation file",
                "swapfile.sys": "app swap file"}
BIG_FILE = 100 * 1024**2


@dataclass
class Hit:
    path: str
    size: int
    mtime: float
    new: bool


@dataclass
class Recent:
    drive: str
    hours: float
    method: str  # journal | walk
    files: int = 0
    new_bytes: int = 0
    modified_bytes: int = 0
    folders: dict[str, list[int]] = field(default_factory=dict)  # folder -> [new bytes, modified bytes, files]
    big: list[Hit] = field(default_factory=list)
    system: list[Hit] = field(default_factory=list)
    seconds: float = 0.0

    def add(self, hit: Hit, depth: int) -> None:
        name = os.path.basename(hit.path).lower()
        if name in SYSTEM_FILES and os.path.dirname(hit.path).rstrip("\\").endswith(":"):
            self.system.append(hit)
            return
        self.files += 1
        parent = os.path.dirname(hit.path)
        prefix = self._prefix()
        if parent.startswith(prefix):
            rel = parent[len(prefix):] or "."  # plain slicing: relpath costs ~5 us per hit
        elif os.path.normcase(parent.rstrip("\\/")) == os.path.normcase(self.drive.rstrip("\\/")):
            rel = "."
        else:
            rel = os.path.relpath(parent, self.drive)
        key = "(root)" if rel == "." else os.sep.join(rel.split(os.sep)[:depth])
        agg = self.folders.setdefault(key, [0, 0, 0])
        agg[0 if hit.new else 1] += hit.size
        agg[2] += 1
        if hit.new:
            self.new_bytes += hit.size
        else:
            self.modified_bytes += hit.size
        if hit.size >= BIG_FILE:
            self.big.append(hit)

    def _prefix(self) -> str:
        p = getattr(self, "_pfx", None)
        if p is None:
            p = self._pfx = self.drive if self.drive.endswith(("\\", "/")) else self.drive + os.sep
        return p

    def merge(self, other: "Recent") -> None:
        """Fold another aggregate (one walk worker's share) into this one."""
        self.files += other.files
        self.new_bytes += other.new_bytes
        self.modified_bytes += other.modified_bytes
        for k, (n, m, f) in other.folders.items():
            agg = self.folders.setdefault(k, [0, 0, 0])
            agg[0] += n
            agg[1] += m
            agg[2] += f
        self.big.extend(other.big)
        self.system.extend(other.system)

    def top_folders(self, n: int) -> list[tuple[str, int, int, int]]:
        """(folder, new bytes, modified bytes, files), by new bytes then modified."""
        return sorted(((k, a[0], a[1], a[2]) for k, a in self.folders.items()),
                      key=lambda t: (-t[1], -t[2]))[:n]


def _created(st: os.stat_result) -> float | None:
    """Creation time when the OS exposes it (Windows st_birthtime/st_ctime, macOS st_birthtime).
    On Linux Python's stat_result lacks st_birthtime and st_ctime is metadata change time (updated
    on every write), so returning None lets callers classify accurately without faking 100% 'new'."""
    bt = getattr(st, "st_birthtime", None)
    if bt is not None:
        return bt
    if IS_WINDOWS:
        return st.st_ctime
    return None


def _is_new(st: os.stat_result, cutoff: float) -> bool:
    ct = _created(st)
    return ct >= cutoff if ct is not None else False


def _walk_one(start: str, cutoff: float, dev: int | None = None) -> list[Hit]:
    """dev: stay on this device (macOS): folders that are other mounted volumes are skipped."""
    hits, stack = [], [start]
    while stack:
        try:
            it = os.scandir(stack.pop())
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if is_reparse_point(st):
                    continue
                if statmod.S_ISDIR(st.st_mode):
                    if dev is None or st.st_dev in (0, dev):  # 0: not reported, assume same volume
                        stack.append(e.path)
                elif statmod.S_ISREG(st.st_mode) and st.st_mtime >= cutoff:
                    hits.append(Hit(e.path, disk_size(e.path, st), st.st_mtime, _is_new(st, cutoff)))
    return hits


def walk(drive: str, hours: float, depth: int = 3, workers: int = 16, now: float | None = None) -> Recent:
    """Parallel work-stealing walk over every folder of the drive so deep trees like C:\\Users
    keep all threads busy instead of stranding workers on small top-level folders."""
    started = time.perf_counter()
    cutoff = (now or time.time()) - hours * 3600
    drive = walk_root(drive)
    dev = None if IS_WINDOWS else os.stat(drive).st_dev
    res = Recent(drive, hours, "walk")

    n_workers = io_threads(workers)
    if n_workers <= 1:
        # Fast single-thread DFS: O(depth) memory and zero queue/thread overhead.
        stack = [drive]
        while stack:
            cur = stack.pop()
            try:
                it = os.scandir(cur)
            except OSError:
                continue
            with it:
                for e in it:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if is_reparse_point(st):
                        continue
                    if statmod.S_ISDIR(st.st_mode):
                        if dev is None or st.st_dev in (0, dev):
                            stack.append(e.path)
                    elif statmod.S_ISREG(st.st_mode) and st.st_mtime >= cutoff:
                        res.add(Hit(e.path, disk_size(e.path, st), st.st_mtime, _is_new(st, cutoff)), depth)
        res.seconds = time.perf_counter() - started
        return res

    work: queue.LifoQueue = queue.LifoQueue()
    work.put(drive)
    lock = threading.Lock()
    pending = [1]
    # Each worker folds its hits into its own aggregate as it goes: memory stays bounded by the
    # number of folders, not by every changed file on the drive (a long --hours window is millions).
    parts: list[Recent] = []

    def worker() -> None:
        mine = Recent(res.drive, hours, "walk")
        with lock:
            parts.append(mine)
        while True:
            cur = work.get()
            if cur is None:
                break
            subdirs: list[str] = []
            try:
                try:
                    it = os.scandir(cur)
                except OSError:
                    it = None
                if it is not None:
                    with it:
                        for e in it:
                            try:
                                st = e.stat(follow_symlinks=False)
                            except OSError:
                                continue
                            if is_reparse_point(st):
                                continue
                            if statmod.S_ISDIR(st.st_mode):
                                if dev is None or st.st_dev in (0, dev):
                                    subdirs.append(e.path)
                            elif statmod.S_ISREG(st.st_mode) and st.st_mtime >= cutoff:
                                mine.add(Hit(e.path, disk_size(e.path, st), st.st_mtime, _is_new(st, cutoff)),
                                         depth)
            except Exception:  # noqa: BLE001 - one bad folder must not end (or hang) the walk
                subdirs = []
            finally:
                with lock:  # always settle the count, or the other workers wait forever
                    pending[0] += len(subdirs) - 1
                    finished = pending[0] == 0
            for d in subdirs:
                work.put(d)
            if finished:
                for _ in range(n_workers):
                    work.put(None)
                break

    pool = [threading.Thread(target=worker, daemon=True) for _ in range(n_workers)]
    for t in pool:
        t.start()
    for t in pool:
        t.join()

    for part in parts:
        res.merge(part)
    res.seconds = time.perf_counter() - started
    return res


# --- change journal -------------------------------------------------------------------------

FSCTL_QUERY_USN_JOURNAL = 0x000900F4
FSCTL_READ_USN_JOURNAL = 0x000900BB
USN_REASON_DATA = 0x1 | 0x2 | 0x4 | 0x10 | 0x20 | 0x40  # data overwrite/extend/truncate (+ named streams)
USN_REASON_FILE_CREATE = 0x100
USN_REASON_FILE_DELETE = 0x200
FILE_ATTRIBUTE_DIRECTORY = 0x10
EPOCH_DIFF = 11644473600  # seconds from 1601 (FILETIME) to 1970
_RECORD_V2 = struct.Struct("<IHHQQqqIIII HH")  # USN_RECORD_V2 header (60 bytes)
_RECORD = _RECORD_V2  # backwards-compatible alias
_RECORD_V3 = struct.Struct("<IHH16s16sqqIIII HH")  # USN_RECORD_V3 header (76 bytes, 128-bit file IDs)
_RECORD_PREFIX = struct.Struct("<IHH")


def _filetime(ft: int) -> float:
    return ft / 10_000_000 - EPOCH_DIFF


def parse_records(buf: bytes | bytearray | memoryview, cutoff: float) -> tuple[int, dict[int | bytes, list]]:
    """One FSCTL_READ_USN_JOURNAL buffer: (next usn, {file id: [newest time, created, deleted]})
    for V2 (64-bit int ID) and V3 (16-byte ID) records of files changed at or after cutoff."""
    mv = memoryview(buf)
    next_usn = struct.unpack_from("<q", mv, 0)[0]
    out: dict[int | bytes, list] = {}
    off = 8
    n = len(mv)
    while off + _RECORD_PREFIX.size <= n:
        length, major, _minor = _RECORD_PREFIX.unpack_from(mv, off)
        if length == 0 or off + length > n:
            break
        if major == 2 and off + _RECORD_V2.size <= n:
            (_l, _maj, _min, ref, _parent, _usn, ts, reason, _src, _sec, attrs,
             _nlen, _noff) = _RECORD_V2.unpack_from(mv, off)
        elif major == 3 and off + _RECORD_V3.size <= n:
            (_l, _maj, _min, ref_b, _parent, _usn, ts, reason, _src, _sec, attrs,
             _nlen, _noff) = _RECORD_V3.unpack_from(mv, off)
            ref = bytes(ref_b)
        else:
            off += length
            continue
        if not (attrs & FILE_ATTRIBUTE_DIRECTORY):
            t = _filetime(ts)
            if t >= cutoff and reason & (USN_REASON_DATA | USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE):
                e = out.setdefault(ref, [t, False, False])
                e[0] = max(e[0], t)
                e[1] = e[1] or bool(reason & USN_REASON_FILE_CREATE)
                e[2] = bool(reason & USN_REASON_FILE_DELETE)  # the last record decides
        off += length
    return next_usn, out


def journal(drive: str, hours: float, depth: int = 3, now: float | None = None) -> Recent:
    """Read the change journal of `drive` (e.g. "D:\\"). Raises OSError when it cannot (not
    elevated, not NTFS, journal off); the caller falls back to walk()."""
    if sys.platform != "win32":
        raise OSError("change journal is Windows only")
    from ctypes import wintypes

    class BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                    ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    k32.OpenFileById.restype = wintypes.HANDLE
    k32.OpenFileById.argtypes = [wintypes.HANDLE, ctypes.c_char_p, wintypes.DWORD, wintypes.DWORD,
                                 ctypes.c_void_p, wintypes.DWORD]
    k32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(BY_HANDLE_FILE_INFORMATION)]
    k32.GetFileInformationByHandle.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    invalid = wintypes.HANDLE(-1).value
    started = time.perf_counter()
    cutoff = (now or time.time()) - hours * 3600
    letter = drive.rstrip("\\")
    vol = k32.CreateFileW(f"\\\\.\\{letter}", 0x80000000, 0x1 | 0x2, None, 3, 0, None)
    if vol in (None, invalid):
        raise OSError(ctypes.get_last_error(), f"cannot open volume {letter} (needs administrator)")
    try:
        jd = ctypes.create_string_buffer(64)
        got = wintypes.DWORD()
        if not k32.DeviceIoControl(vol, FSCTL_QUERY_USN_JOURNAL, None, 0, jd, 64, ctypes.byref(got), None):
            raise OSError(ctypes.get_last_error(), "no change journal on this volume")
        journal_id, first_usn, next_usn = struct.unpack_from("<Qqq", jd.raw, 0)
        changed: dict[int | bytes, list] = {}
        start = first_usn
        buf = ctypes.create_string_buffer(1 << 20)
        buf_mv = memoryview(buf)
        reason_mask = USN_REASON_DATA | USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE
        while start < next_usn:
            req = struct.pack("<qIIQQQ", start, reason_mask, 0, 0, 0, journal_id)
            if not k32.DeviceIoControl(vol, FSCTL_READ_USN_JOURNAL, req, len(req), buf, len(buf),
                                       ctypes.byref(got), None):
                raise OSError(ctypes.get_last_error(), "reading the change journal failed")
            nxt, recs = parse_records(buf_mv[:got.value], cutoff)
            for ref, (t, created, deleted) in recs.items():
                if deleted:
                    changed.pop(ref, None)
                    continue
                e = changed.get(ref)
                if e is None:
                    changed[ref] = [t, created, False]
                else:
                    e[0], e[1], e[2] = max(e[0], t), e[1] or created, False
            if nxt <= start or got.value <= 8:
                break
            start = nxt

        res = Recent(drive, hours, "journal")
        local = threading.local()
        FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000

        def lookup(item) -> Hit | None:
            """One changed file: open it by id, read its path and size. Runs on a pool thread;
            ctypes releases the GIL around each call, so the handles open in parallel."""
            ref, (t, created, deleted) = item
            if deleted:
                return None
            bufs = getattr(local, "bufs", None)
            if bufs is None:
                bufs = local.bufs = (ctypes.create_unicode_buffer(32768), BY_HANDLE_FILE_INFORMATION())
            path_buf, finfo = bufs
            if isinstance(ref, bytes):
                desc = struct.pack("<II16s", 24, 2, ref)  # ExtendedFileIdType (128-bit)
            else:
                desc = struct.pack("<IIQ8x", 24, 0, ref)  # FileIdType (64-bit)
            h = k32.OpenFileById(vol, desc, 0x80, 0x1 | 0x2 | 0x4, None, FILE_FLAG_OPEN_REPARSE_POINT)
            if h in (None, invalid):
                return None
            try:
                n = k32.GetFinalPathNameByHandleW(h, path_buf, len(path_buf), 0)
                if not n or n >= len(path_buf):
                    return None
                raw_p = path_buf.value
                path = ("\\\\" + raw_p[8:]) if raw_p.startswith("\\\\?\\UNC\\") else raw_p.removeprefix("\\\\?\\")
                if k32.GetFileInformationByHandle(h, ctypes.byref(finfo)):
                    if finfo.dwFileAttributes & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE):
                        fsize = 0
                    else:
                        fsize = (finfo.nFileSizeHigh << 32) | finfo.nFileSizeLow
                else:
                    fsize = -1
            finally:
                k32.CloseHandle(h)
            if fsize < 0:
                try:
                    st = os.stat(path, follow_symlinks=False)
                    fsize = disk_size(path, st)
                except OSError:
                    return None
            return Hit(path, fsize, t, created)

        items = list(changed.items())
        changed.clear()
        with ThreadPoolExecutor(max_workers=io_threads(8)) as pool:
            for hit in pool.map(lookup, items, chunksize=256):
                if hit is not None:
                    res.add(hit, depth)
        res.seconds = time.perf_counter() - started
        return res
    finally:
        k32.CloseHandle(vol)


def from_fsevents(drive: str, hours: float, depth: int = 3, now: float | None = None, store=None) -> Recent:
    """recent() from the FSEvents history: the folders changed since the bookmark taken before the
    window began, each listed one level deep (or walked whole when FSEvents says to). OSError when
    there is no bookmark that old or the history cannot be replayed (then walk)."""
    from yuma import fsevents
    from yuma.store import Store

    started = time.perf_counter()
    now = now if now is not None else time.time()
    cutoff = now - hours * 3600
    own = store is None
    store = store or Store()
    try:
        mark = fsevents.id_before(store, cutoff)
        fsevents.bookmark(store, now)
    finally:
        if own:
            store.close()
    if mark is None:
        raise OSError("no FSEvents bookmark from before the window yet (yuma takes one with each status, "
                      "recent and watch tick)")
    root = drive.rstrip("/") or "/"
    dirs, deep = fsevents.changed_dirs(root, mark[1])
    dev = os.stat(root).st_dev
    res = Recent(root, hours, "fsevents")
    seen: set[str] = set()

    def add_file(path: str, st: os.stat_result) -> None:
        if path not in seen:
            seen.add(path)
            res.add(Hit(path, disk_size(path, st), st.st_mtime, _is_new(st, cutoff)), depth)

    for d in sorted(deep):
        if any(d == x or d.startswith(x.rstrip("/") + "/") for x in deep if x != d):
            continue  # inside another folder that is walked whole anyway
        for h in _walk_one(d, cutoff, dev):
            if h.path not in seen:
                seen.add(h.path)
                res.add(h, depth)
    for d in dirs:
        if any(d == x or d.startswith(x.rstrip("/") + "/") for x in deep):
            continue
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if (statmod.S_ISREG(st.st_mode) and not is_reparse_point(st) and st.st_mtime >= cutoff
                        and st.st_dev in (0, dev)):
                    add_file(e.path, st)
    res.seconds = time.perf_counter() - started
    return res


def recent(drive: str, hours: float, depth: int = 3, method: str = "auto") -> Recent:
    if method in ("auto", "journal") and IS_WINDOWS:
        try:
            return journal(drive, hours, depth)
        except OSError:
            if method == "journal":
                raise
    if method in ("auto", "fsevents") and sys.platform == "darwin":
        try:
            return from_fsevents(drive, hours, depth)
        except OSError:
            if method == "fsevents":
                raise
    if method == "journal" and not IS_WINDOWS:
        return journal(drive, hours, depth)  # raises the usual "Windows only" error
    return walk(drive, hours, depth)
