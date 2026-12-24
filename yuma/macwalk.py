"""Faster folder listings on macOS: getattrlistbulk(2) instead of scandir + one lstat per entry.

os.scandir on macOS gets names and types from the directory, then every DirEntry.stat() is one
more lstat system call. getattrlistbulk returns the name and the attributes of many entries in
one call. Measured on a 10-core M-series Mac, 50k files in one folder: 0.11 s vs 0.21-0.29 s
(bench/bench_io.py --mac-bulk compares the two on your machine).

The attributes become a small stat-like object with exactly the fields yuma's walks read
(st_mode, st_dev, st_ino, st_nlink, st_uid, st_size, st_mtime/_ns, st_ctime_ns, st_birthtime),
equal to what lstat reports: the delete step compares device, inode and ctime with a fresh lstat,
so any difference would only make files "changed since the scan", never delete the wrong one.

A volume that does not support the call (some network or FUSE file systems) raises, and the
caller falls back to os.scandir. YUMA_MAC_BULK=0 turns it off.
"""
import ctypes
import os
import stat as statmod
import struct
import sys

ATTR_BIT_MAP_COUNT = 5
ATTR_CMN_NAME = 0x00000001
ATTR_CMN_DEVID = 0x00000002
ATTR_CMN_OBJTYPE = 0x00000008
ATTR_CMN_CRTIME = 0x00000200
ATTR_CMN_MODTIME = 0x00000400
ATTR_CMN_CHGTIME = 0x00000800
ATTR_CMN_OWNERID = 0x00008000
ATTR_CMN_ACCESSMASK = 0x00020000
ATTR_CMN_FILEID = 0x02000000
ATTR_CMN_ERROR = 0x20000000
ATTR_CMN_RETURNED_ATTRS = 0x80000000
ATTR_DIR_LINKCOUNT = 0x00000001
ATTR_DIR_DATALENGTH = 0x00000020
ATTR_FILE_LINKCOUNT = 0x00000001
ATTR_FILE_ALLOCSIZE = 0x00000004
ATTR_FILE_DATALENGTH = 0x00000200

COMMON = (ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_ERROR | ATTR_CMN_DEVID | ATTR_CMN_OBJTYPE
          | ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_CHGTIME | ATTR_CMN_OWNERID | ATTR_CMN_ACCESSMASK
          | ATTR_CMN_FILEID)
DIR = ATTR_DIR_LINKCOUNT | ATTR_DIR_DATALENGTH
FILE = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH
# vnode types (sys/vnode.h)
_TYPE_BITS = {1: statmod.S_IFREG, 2: statmod.S_IFDIR, 3: statmod.S_IFBLK, 4: statmod.S_IFCHR, 5: statmod.S_IFLNK,
              6: statmod.S_IFSOCK, 7: statmod.S_IFIFO}
BUF_SIZE = 256 * 1024

_U32 = struct.Struct("=I")
_RET = struct.Struct("=5I")
_REF = struct.Struct("=iI")
_TS = struct.Struct("=qq")
_U64 = struct.Struct("=Q")
_OFF = struct.Struct("=q")
# The usual record, every requested attribute present and no error (ATTR_CMN_ERROR then is not in
# it): unpacked in one call; the slow path below handles anything else. Length, returned attrs x5,
# name ref, dev, type, crtime, mtime, ctime, uid, access mask, file id, then the file's link
# count and size (a folder's size only). The name itself follows, inside the record's length.
_FAST = struct.Struct("=I5IiIIIqqqqqqIIQIqq")  # ... link count, allocated size, size
_FAST_DIR = struct.Struct("=I5IiIIIqqqqqqIIQq")
COMMON_OK = COMMON & ~ATTR_CMN_ERROR


_DEV_UNSIGNED: bool | None = None


def py_dev(raw: int) -> int:
    """A 32-bit dev_t as this Python's os.stat() reports it. With the high bit set (devfs, some
    disk images) older Pythons give a negative number and 3.14+ the sign-extended unsigned 64-bit
    one; which this interpreter does is read once from /dev, whose number has that bit on a Mac."""
    global _DEV_UNSIGNED
    raw &= 0xFFFFFFFF
    if raw < 1 << 31:
        return raw
    if _DEV_UNSIGNED is None:
        try:
            probe = os.stat("/dev").st_dev
            _DEV_UNSIGNED = probe >= 1 << 31 if (probe < 0 or probe >= 1 << 31) else sys.version_info >= (3, 14)
        except OSError:
            _DEV_UNSIGNED = sys.version_info >= (3, 14)
    neg = raw - (1 << 32)
    return neg + (1 << 64) if _DEV_UNSIGNED else neg


class AttrList(ctypes.Structure):
    _fields_ = [("bitmapcount", ctypes.c_ushort), ("reserved", ctypes.c_uint16), ("commonattr", ctypes.c_uint32),
                ("volattr", ctypes.c_uint32), ("dirattr", ctypes.c_uint32), ("fileattr", ctypes.c_uint32),
                ("forkattr", ctypes.c_uint32)]


class BulkStat:
    """What lstat would say about one entry, from its getattrlistbulk record."""
    __slots__ = ("st_mode", "st_dev", "st_ino", "st_nlink", "st_uid", "st_size", "st_mtime", "st_mtime_ns", "st_blocks",
                 "st_ctime", "st_ctime_ns", "st_birthtime")

    def __repr__(self) -> str:
        return f"BulkStat(mode={oct(self.st_mode)}, ino={self.st_ino}, size={self.st_size})"


_lib = None
_attrs = None
_tls = None


def available() -> bool:
    global _lib, _attrs, _tls
    if sys.platform != "darwin" or os.environ.get("YUMA_MAC_BULK", "1").lower() in ("0", "off", "false", "no"):
        return False
    if _lib is None:
        try:
            lib = ctypes.CDLL(None, use_errno=True)
            lib.getattrlistbulk.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                            ctypes.c_uint64]
            lib.getattrlistbulk.restype = ctypes.c_int
        except (OSError, AttributeError, TypeError, ValueError):  # TypeError: CDLL(None) on Windows (fake macOS)
            _lib = False
            return False
        import threading

        _lib = lib
        _attrs = AttrList(ATTR_BIT_MAP_COUNT, 0, COMMON, 0, DIR, FILE, 0)
        _tls = threading.local()
    return bool(_lib)


def _buffer():
    buf = getattr(_tls, "buf", None)
    if buf is None:
        buf = _tls.buf = ctypes.create_string_buffer(BUF_SIZE)
    return buf


class Unsupported(OSError):
    """The volume does not do getattrlistbulk: list it with os.scandir instead."""


_UNSUPPORTED = {45, 22, 78}  # ENOTSUP, EINVAL, ENOSYS


def scandir_stat(path: str) -> list[tuple[str, str, object]]:
    """The same answer from os.scandir + lstat (entries that cannot be stat'ed are left out)."""
    out = []
    with os.scandir(path) as it:
        for e in it:
            try:
                out.append((e.name, e.path, e.stat(follow_symlinks=False)))
            except OSError:
                continue
    return out


def entries(path: str) -> list[tuple[str, str, object]]:
    """listdir_stat, or scandir_stat on a volume without getattrlistbulk. OSError when path cannot be listed."""
    try:
        return listdir_stat(path)
    except Unsupported:
        return scandir_stat(path)


def listdir_stat(path: str) -> list[tuple[str, str, BulkStat]]:
    """[(name, full path, stat)] for every entry of path, like scandir + lstat. Raises OSError
    when the folder cannot be opened or the volume does not support getattrlistbulk."""
    if not available():
        raise Unsupported("getattrlistbulk unavailable")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    out: list[tuple[str, str, BulkStat]] = []
    buf = _buffer()
    join = os.path.join
    u32, ret, ref, ts, u64, off_t = (_U32.unpack_from, _RET.unpack_from, _REF.unpack_from,
                                          _TS.unpack_from, _U64.unpack_from, _OFF.unpack_from)
    try:
        while True:
            n = _lib.getattrlistbulk(fd, ctypes.byref(_attrs), buf, BUF_SIZE, 0)
            if n < 0:
                err = ctypes.get_errno()
                raise (Unsupported if err in _UNSUPPORTED else OSError)(err, os.strerror(err), path)
            if n == 0:
                break
            raw = buf.raw
            pos = 0
            fast, fast_dir, fsize, dsize = _FAST.unpack_from, _FAST_DIR.unpack_from, _FAST.size, _FAST_DIR.size
            for _ in range(n):
                (length,) = u32(raw, pos)
                cmn, _vol, dra, fil, _frk = ret(raw, pos + 4)
                r = None
                if cmn == COMMON_OK and fil == FILE and not dra and length >= fsize:
                    r = fast(raw, pos)
                    nlink, blocks, size = r[19], r[20] // 512, r[21]
                elif cmn == COMMON_OK and dra == ATTR_DIR_DATALENGTH and not fil and length >= dsize:
                    r = fast_dir(raw, pos)
                    nlink, blocks, size = 1, 0, r[19]
                if r is not None:
                    na = pos + 24 + r[6]
                    name = raw[na:na + r[7] - 1].decode("utf-8", "surrogateescape")
                    st = BulkStat()
                    # floats as CPython makes them (sec + nsec * 1e-9), equal to os.lstat's to the last bit
                    st.st_dev, st.st_birthtime = py_dev(r[8]), r[10] + r[11] * 1e-9
                    st.st_mtime_ns = r[12] * 1_000_000_000 + r[13]
                    st.st_mtime = r[12] + r[13] * 1e-9
                    st.st_ctime_ns = r[14] * 1_000_000_000 + r[15]
                    st.st_ctime = r[14] + r[15] * 1e-9
                    st.st_uid, st.st_ino, st.st_nlink, st.st_size = r[16], r[18], nlink, size
                    st.st_blocks = blocks
                    st.st_mode = _TYPE_BITS.get(r[9], 0) | (r[17] & 0o7777)
                    out.append((name, join(path, name), st))
                    pos += length
                    continue
                p = pos + 4
                cmn, _vol, dra, fil, _frk = ret(raw, p)
                p += 20
                err = 0
                if cmn & ATTR_CMN_ERROR:  # getattrlistbulk(2): the error comes right after the returned attrs
                    (err,) = u32(raw, p)
                    p += 4
                name_at = p
                noff, nlen = ref(raw, p)
                p += 8
                name = raw[name_at + noff:name_at + noff + nlen - 1].decode("utf-8", "surrogateescape")
                pos += length
                if err or not (cmn & ATTR_CMN_FILEID):
                    continue  # this one entry could not be read: skip it, as a failed lstat would
                st = BulkStat()
                st.st_dev = py_dev(u32(raw, p)[0]) if cmn & ATTR_CMN_DEVID else 0
                p += 4 if cmn & ATTR_CMN_DEVID else 0
                (otype,) = u32(raw, p) if cmn & ATTR_CMN_OBJTYPE else (0,)
                p += 4 if cmn & ATTR_CMN_OBJTYPE else 0
                if cmn & ATTR_CMN_CRTIME:
                    s, ns = ts(raw, p)
                    st.st_birthtime = s + ns * 1e-9
                    p += 16
                else:
                    st.st_birthtime = 0.0
                s, ns = ts(raw, p) if cmn & ATTR_CMN_MODTIME else (0, 0)
                p += 16 if cmn & ATTR_CMN_MODTIME else 0
                st.st_mtime_ns = s * 1_000_000_000 + ns
                st.st_mtime = s + ns * 1e-9
                s, ns = ts(raw, p) if cmn & ATTR_CMN_CHGTIME else (0, 0)
                p += 16 if cmn & ATTR_CMN_CHGTIME else 0
                st.st_ctime_ns = s * 1_000_000_000 + ns
                st.st_ctime = s + ns * 1e-9
                (st.st_uid,) = u32(raw, p) if cmn & ATTR_CMN_OWNERID else (0,)
                p += 4 if cmn & ATTR_CMN_OWNERID else 0
                (mask,) = u32(raw, p) if cmn & ATTR_CMN_ACCESSMASK else (0,)
                p += 4 if cmn & ATTR_CMN_ACCESSMASK else 0
                (st.st_ino,) = u64(raw, p)
                p += 8
                st.st_mode = _TYPE_BITS.get(otype, 0) | (mask & 0o7777)
                st.st_nlink, st.st_size, st.st_blocks = 1, 0, 0
                if dra & ATTR_DIR_LINKCOUNT:
                    (st.st_nlink,) = u32(raw, p)
                    p += 4
                if dra & ATTR_DIR_DATALENGTH:
                    (st.st_size,) = off_t(raw, p)
                    p += 8
                if fil & ATTR_FILE_LINKCOUNT:
                    (st.st_nlink,) = u32(raw, p)
                    p += 4
                if fil & ATTR_FILE_ALLOCSIZE:
                    st.st_blocks = off_t(raw, p)[0] // 512
                    p += 8
                if fil & ATTR_FILE_DATALENGTH:
                    (st.st_size,) = off_t(raw, p)
                    p += 8
                out.append((name, join(path, name), st))
    finally:
        os.close(fd)
    return out
