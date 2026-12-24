"""Identical big files: report only.

Files are grouped by size, then by a hash of their first and last 64 KB, then by a full hash, so
only real twins are read in full. Hard links to one file are one file, not twins. On APFS (macOS)
two copies made with `cp -c` share their blocks already; their clone id says so, and they are not
counted as wasted.

Nothing is changed: the report says how much a copy costs and, on APFS, that replacing a copy with
a clone (`cp -c original copy`) gives the space back while both names stay independent files.
"""
import ctypes
import hashlib
import os
import stat as statmod
import struct
import sys
from dataclasses import dataclass

EDGE = 64 * 1024
CHUNK = 1024 * 1024
SKIP_DIRS = frozenset({".git", "node_modules", ".Trash", "$RECYCLE.BIN", "System Volume Information"})


@dataclass
class Group:
    size: int
    paths: list[str]
    clones: int = 0  # copies that already share their blocks with another one in the group (APFS clones)

    @property
    def wasted(self) -> int:
        return self.size * max(0, len(self.paths) - 1 - self.clones)


def _clone_id(path: str) -> int | None:
    """macOS: the APFS clone id (ATTR_CMNEXT_CLONEID), equal for files that share their blocks."""
    if sys.platform != "darwin":
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        _ = libc.getattrlist
    except (OSError, AttributeError, TypeError, ValueError):
        return None

    class AttrList(ctypes.Structure):
        _fields_ = [("bitmapcount", ctypes.c_ushort), ("reserved", ctypes.c_uint16),
                    ("commonattr", ctypes.c_uint32), ("volattr", ctypes.c_uint32), ("dirattr", ctypes.c_uint32),
                    ("fileattr", ctypes.c_uint32), ("forkattr", ctypes.c_uint32)]

    ATTR_BIT_MAP_COUNT, ATTR_CMN_RETURNED_ATTRS, FSOPT_ATTR_CMN_EXTENDED = 5, 0x80000000, 0x20
    ATTR_CMNEXT_CLONEID = 0x00000100
    al = AttrList(ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_RETURNED_ATTRS, 0, 0, 0, ATTR_CMNEXT_CLONEID)
    buf = ctypes.create_string_buffer(64)
    if libc.getattrlist(os.fsencode(path), ctypes.byref(al), buf, ctypes.sizeof(buf), FSOPT_ATTR_CMN_EXTENDED) != 0:
        return None
    # u_int32_t length; attribute_set_t returned (5 x u_int32); then the u_int64 clone id
    _length, *returned = struct.unpack_from("=6I", buf, 0)
    if not returned[4] & ATTR_CMNEXT_CLONEID:  # forkattr slot holds the extended common attributes
        return None
    return struct.unpack_from("=Q", buf, 24)[0] or None


def _hash(path: str, edges_only: bool) -> bytes | None:
    h = hashlib.blake2b(digest_size=20)
    try:
        with open(path, "rb") as fh:
            if edges_only:
                h.update(fh.read(EDGE))
                size = os.fstat(fh.fileno()).st_size
                if size > 2 * EDGE:
                    fh.seek(-EDGE, os.SEEK_END)
                    h.update(fh.read(EDGE))
            else:
                for block in iter(lambda: fh.read(CHUNK), b""):
                    h.update(block)
    except OSError:
        return None
    return h.digest()


def find(roots: list[str], min_bytes: int = 50 * 1024**2, *, progress=None) -> list[Group]:
    """Groups of identical files of at least min_bytes under roots, biggest waste first."""
    from yuma.cleaner import is_cloud_placeholder, is_reparse_point

    by_size: dict[int, list[tuple[str, tuple[int, int]]]] = {}
    stack = list(roots)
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
                    if e.name not in SKIP_DIRS:
                        stack.append(e.path)
                elif statmod.S_ISREG(st.st_mode) and st.st_size >= min_bytes and not is_cloud_placeholder(st):
                    if not st.st_ino:  # Windows: the folder listing has no file ids, ask the file itself
                        try:
                            st = os.stat(e.path, follow_symlinks=False)
                        except OSError:
                            continue
                    by_size.setdefault(st.st_size, []).append((e.path, (st.st_dev, st.st_ino)))
    groups: list[Group] = []
    for size, files in by_size.items():
        uniq = list({ident: p for p, ident in files}.items())  # hard links are one file
        if len(uniq) < 2:
            continue
        for edges_only in (True, False):
            buckets: dict[bytes, list] = {}
            for ident, p in uniq:
                d = _hash(p, edges_only)
                if d is not None:
                    buckets.setdefault(d, []).append((ident, p))
                if progress:
                    progress(p)
            uniq = [x for b in buckets.values() if len(b) > 1 for x in b]
            if not edges_only:
                for b in buckets.values():
                    if len(b) > 1:
                        paths = sorted(p for _i, p in b)
                        ids = [_clone_id(p) for p in paths]
                        # files sharing a clone id share their blocks: count each block set once
                        distinct = len({c for c in ids if c is not None}) + sum(1 for c in ids if c is None)
                        clones = len(paths) - distinct
                        groups.append(Group(size, paths, clones))
            if not uniq:
                break
    return sorted(groups, key=lambda g: -g.wasted)
