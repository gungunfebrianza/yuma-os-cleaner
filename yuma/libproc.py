"""Who has a file open, on macOS, without running lsof.

lsof answers by walking every process's file table and memory map, then printing text for the
caller to parse. yuma used to start it once per 200 paths: on a temp folder with 8,000 idle
folders that was 99 runs of 1.4 s each, 90% of `yuma status`. The same information comes from
libproc (the API lsof itself is built on) in one pass inside this process:

  proc_listallpids                       every process we can see
  proc_pidinfo(PROC_PIDLISTFDS)          its open file descriptors
  proc_pidfdinfo(PROC_PIDFDVNODEPATHINFO) device, inode and path of each open file
  proc_pidinfo(PROC_PIDVNODEPATHINFO)    its working directory
  proc_pidinfo(PROC_PIDREGIONPATHINFO2)  files mapped into memory (a loaded library, a model):
                                         these hold no descriptor once mapped
  proc_pidinfo(PROC_PIDREGIONPATHINFO3)  first: does it map anything from the volume we look at?
                                         (system agents map only the sealed system volume)

The result is the same shape as the Linux /proc index (owners.scan_proc): (st_dev, st_ino) ->
{(pid, name)}, so a path is matched by identity, whatever its spelling (/var vs /private/var).
Like lsof run without sudo, only processes this user may inspect are seen.
"""
import ctypes
import ctypes.util
import os
import stat as statmod
import struct
import sys

PROC_ALL_PIDS = 1
PROC_PIDLISTFDS = 1
PROC_PIDREGIONPATHINFO2 = 22  # like PROC_PIDREGIONPATHINFO, but only regions backed by a file
PROC_PIDREGIONPATHINFO3 = 23  # the first file-backed region on one file system (arg: its 64-bit fsid)
PROC_PIDVNODEPATHINFO = 9
PROC_PIDFDVNODEPATHINFO = 2
PROX_FDTYPE_VNODE = 1
MAXPATHLEN = 1024

# struct proc_fdinfo { int32_t proc_fd; uint32_t proc_fdtype; }
_FDINFO = struct.Struct("=iI")
# struct vinfo_stat starts: uint32_t vst_dev; uint16_t vst_mode; uint16_t vst_nlink; uint64_t vst_ino;
_VSTAT_HEAD = struct.Struct("=IHHQ")
_VINFO_STAT_SIZE = 136
_VNODE_INFO_SIZE = _VINFO_STAT_SIZE + 4 + 4 + 8  # vi_stat, vi_type, vi_pad, vi_fsid
_VNODE_INFO_PATH_SIZE = _VNODE_INFO_SIZE + MAXPATHLEN  # 1176
_PROC_FILEINFO_SIZE = 24
VNODE_FDINFOWITHPATH_SIZE = _PROC_FILEINFO_SIZE + _VNODE_INFO_PATH_SIZE  # 1200
PROC_VNODEPATHINFO_SIZE = 2 * _VNODE_INFO_PATH_SIZE  # cdir, rdir
# struct proc_regioninfo: 4 x uint32, uint64 pri_offset, 14 x uint32, then pri_address and pri_size
_REGIONINFO_SIZE = 96
_REGION_ADDR = struct.Struct("=QQ")
_REGION_ADDR_OFF = 80
PROC_REGIONWITHPATHINFO_SIZE = _REGIONINFO_SIZE + _VNODE_INFO_PATH_SIZE
REGIONS_MAX = 4096  # a process with more file-backed regions than this is cut short (never seen)

Owner = tuple[int, str]

_lib = None
_lib_error: str | None = None


def _load():
    global _lib, _lib_error
    if _lib is not None or _lib_error is not None:
        return _lib
    if sys.platform != "darwin":
        _lib_error = "not macOS"
        return None
    try:
        lib = ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib", use_errno=True)
        lib.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
        lib.proc_listpids.restype = ctypes.c_int
        lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidinfo.restype = ctypes.c_int
        lib.proc_pidfdinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidfdinfo.restype = ctypes.c_int
        lib.proc_name.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        lib.proc_name.restype = ctypes.c_int
    except (OSError, AttributeError, TypeError, ValueError) as e:
        _lib_error = str(e)
        return None
    _lib = lib
    return lib


def available() -> bool:
    return _load() is not None


def list_pids() -> list[int]:
    lib = _load()
    if lib is None:
        raise OSError(_lib_error or "libproc unavailable")
    n = lib.proc_listpids(PROC_ALL_PIDS, 0, None, 0)
    if n <= 0:
        raise OSError(ctypes.get_errno(), "proc_listpids failed")
    for _ in range(3):
        cap = n // 4 + 64
        buf = (ctypes.c_int * cap)()
        got = lib.proc_listpids(PROC_ALL_PIDS, 0, buf, ctypes.sizeof(buf))
        if got <= 0:
            raise OSError(ctypes.get_errno(), "proc_listpids failed")
        if got < ctypes.sizeof(buf):
            return [p for p in buf[: got // 4] if p > 0]
        n = got * 2
    return [p for p in buf if p > 0]


def _name(lib, pid: int) -> str:
    buf = ctypes.create_string_buffer(256)
    n = lib.proc_name(pid, buf, ctypes.sizeof(buf))
    return buf.value.decode("utf-8", "replace") if n > 0 else "?"


def _signed_dev(dev: int) -> int:
    """vst_dev (32 bits) as os.stat() reports st_dev in this Python (see macwalk.py_dev)."""
    from yuma.macwalk import py_dev

    return py_dev(dev)


# ctypes drops the GIL inside each call, but the kernel serializes these lookups: 8 threads were
# 1.5-3x slower than one on a 10-core M-series Mac (lock contention), so one it is.
SCAN_THREADS = 1


def fsid_of(path: str) -> int | None:
    """The 64-bit file system id of the volume holding path (statfs f_fsid), as the kernel compares
    it in PROC_PIDREGIONPATHINFO3. None when it cannot be read."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = getattr(libc, "statfs$INODE64", None) or libc.statfs
        buf = ctypes.create_string_buffer(4096)  # struct statfs is 2168 bytes
        if fn(os.fsencode(path), buf) != 0:
            return None
        lo, hi = struct.unpack_from("=ii", buf, 48)  # f_fsid after bsize, iosize and 5 uint64 counts
        return (lo & 0xFFFFFFFF) | ((hi & 0xFFFFFFFF) << 32)
    except (OSError, AttributeError, TypeError, ValueError):
        return None


def _fsids(prefixes: tuple[str, ...] | None) -> tuple[int, ...] | None:
    """The volumes the prefixes are on, or None (walk every region) when any is unknown."""
    if not prefixes:
        return None
    out = set()
    for p in prefixes:
        probe = p
        while probe and not os.path.exists(probe):
            parent = os.path.dirname(probe)
            if parent == probe:
                break
            probe = parent
        f = fsid_of(probe or "/")
        if f is None:
            return None
        out.add(f)
    return tuple(sorted(out))


def scan(prefixes: tuple[str, ...] | None = None, skip_pid: int | None = None,
         *, mapped: bool = True, threads: int = SCAN_THREADS) -> dict[tuple[int, int], set[Owner]]:
    """(st_dev, st_ino) -> {(pid, name)} for every regular file or directory a process we can see
    has open, maps, or works in. prefixes: only paths under these (the kernel reports resolved
    paths: /private/var/..., pass both spellings, see owners.path_prefixes). Raises OSError when
    libproc cannot be used at all, so callers can fall back to lsof.

    Almost all of the time is spent in the kernel (about 25 us per descriptor and per mapped
    region, 1-2 s for 700 processes), and ctypes releases the GIL for each call, so the processes
    are split over a few threads."""
    lib = _load()
    if lib is None:
        raise OSError(_lib_error or "libproc unavailable")
    pids = [p for p in list_pids() if p != skip_pid]
    # APFS and HFS+ are usually case-insensitive and the kernel reports a path in its on-disk case:
    # compare without case (a wider match only adds entries; lookups are by device and inode)
    want = tuple(os.fsencode(p).lower() for p in prefixes) if prefixes is not None else None
    fsids = _fsids(prefixes) if mapped else None
    n = max(1, min(threads, len(pids) // 16 or 1))
    if n == 1:
        return _scan_pids(lib, pids, want, mapped, fsids)
    from concurrent.futures import ThreadPoolExecutor

    index: dict[tuple[int, int], set[Owner]] = {}
    with ThreadPoolExecutor(max_workers=n) as pool:
        for part in pool.map(lambda ch: _scan_pids(lib, ch, want, mapped, fsids), [pids[i::n] for i in range(n)]):
            for k, v in part.items():
                index.setdefault(k, set()).update(v)
    return index


def _scan_pids(lib, pids: list[int], want: tuple[bytes, ...] | None, mapped: bool,
               fsids: tuple[int, ...] | None = None) -> dict[tuple[int, int], set[Owner]]:
    index: dict[tuple[int, int], set[Owner]] = {}
    fdbuf = ctypes.create_string_buffer(256 * _FDINFO.size)
    vbuf = ctypes.create_string_buffer(VNODE_FDINFOWITHPATH_SIZE)
    cbuf = ctypes.create_string_buffer(PROC_VNODEPATHINFO_SIZE)
    rbuf = ctypes.create_string_buffer(PROC_REGIONWITHPATHINFO_SIZE)
    vaddr, caddr, raddr = ctypes.addressof(vbuf), ctypes.addressof(cbuf), ctypes.addressof(rbuf)
    string_at, vhead, fdinfo, region = ctypes.string_at, _VSTAT_HEAD.unpack_from, _FDINFO.unpack_from, \
        _REGION_ADDR.unpack_from
    pidinfo, pidfdinfo = lib.proc_pidinfo, lib.proc_pidfdinfo
    S_IFMT, S_IFREG, S_IFDIR = 0o170000, statmod.S_IFREG, statmod.S_IFDIR

    def add(pid: int, name_box: list, buf, addr: int, off: int) -> None:
        # the path first (a C string read, no copy of the 1 KB buffer), then only matches are decoded
        path = string_at(addr + off + _VNODE_INFO_SIZE)
        if not path or (want is not None and not path.lower().startswith(want)):
            return
        dev, mode, _nlink, ino = vhead(buf, off)
        if mode & S_IFMT not in (S_IFREG, S_IFDIR):
            return
        if name_box[0] is None:
            name_box[0] = _name(lib, pid)
        index.setdefault((_signed_dev(dev), ino), set()).add((pid, name_box[0]))

    for pid in pids:
        name_box: list = [None]
        # working directory
        if pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, cbuf, PROC_VNODEPATHINFO_SIZE) == PROC_VNODEPATHINFO_SIZE:
            add(pid, name_box, cbuf, caddr, 0)
        # open descriptors
        need = pidinfo(pid, PROC_PIDLISTFDS, 0, None, 0)
        if need > 0:
            if need > len(fdbuf):
                fdbuf = ctypes.create_string_buffer(need + 64 * _FDINFO.size)
            got = pidinfo(pid, PROC_PIDLISTFDS, 0, fdbuf, len(fdbuf))
            for i in range(0, max(0, got) - _FDINFO.size + 1, _FDINFO.size):
                fd, ftype = fdinfo(fdbuf, i)
                if ftype != PROX_FDTYPE_VNODE:
                    continue
                if pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, vbuf,
                             VNODE_FDINFOWITHPATH_SIZE) == VNODE_FDINFOWITHPATH_SIZE:
                    add(pid, name_box, vbuf, vaddr, _PROC_FILEINFO_SIZE)
        if not mapped:
            continue
        # files mapped into memory: walk the file-backed regions, address by address, from the
        # first one on a volume we look at (none: nothing of ours can be mapped, skip the walk)
        addr = 0
        if fsids is not None:
            firsts = []
            for f in fsids:
                if pidinfo(pid, PROC_PIDREGIONPATHINFO3, f, rbuf,
                           PROC_REGIONWITHPATHINFO_SIZE) == PROC_REGIONWITHPATHINFO_SIZE:
                    firsts.append(region(rbuf, _REGION_ADDR_OFF)[0])
            if not firsts:
                continue
            addr = min(firsts)
        for _ in range(REGIONS_MAX):
            if pidinfo(pid, PROC_PIDREGIONPATHINFO2, addr, rbuf,
                       PROC_REGIONWITHPATHINFO_SIZE) != PROC_REGIONWITHPATHINFO_SIZE:
                break
            add(pid, name_box, rbuf, raddr, _REGIONINFO_SIZE)
            start, size = region(rbuf, _REGION_ADDR_OFF)
            nxt = start + max(size, 1)
            if nxt <= addr:
                break
            addr = nxt
    return index
