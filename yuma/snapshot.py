"""Point-in-time picture of the temp roots, grouped by family.

quick: top-level entries only (one listing per root, seconds even on 100k files). Gives entry
       counts and newest mtime, enough to see a leak by new-dir rate.
full:  also walks every entry for file counts and bytes (junction-safe, reuses the cleaner walk).
"""
import os
import shutil
import stat as statmod
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from yuma.cleaner import DEFAULT_EXCLUDES, Matcher, _walk, _WalkStats, disk_size, is_reparse_point
from yuma._win32 import DRIVE_FIXED, drive_type
from yuma.families import family_of
from yuma.paths import temp_roots
from yuma.platforms import IS_LINUX, io_threads


@dataclass
class FamilyStat:
    family: str
    entries: int = 0
    files: int = 0
    bytes: int = 0
    oldest: float = 0.0
    newest: float = 0.0
    sample: str = ""  # one real entry name, for humans


@dataclass
class Snapshot:
    ts: float
    full: bool
    free_bytes: int = 0
    disk_bytes: int = 0
    families: dict[str, FamilyStat] = field(default_factory=dict)
    # Claude Code sessions measured for this (full) snapshot, kept so the same tick does not walk
    # them again. Not stored in the database.
    sessions: list | None = field(default=None, repr=False, compare=False)

    @property
    def total_bytes(self) -> int:
        return sum(f.bytes for f in self.families.values())

    @property
    def total_files(self) -> int:
        return sum(f.files for f in self.families.values())

    @property
    def total_entries(self) -> int:
        return sum(f.entries for f in self.families.values())


def list_entries(roots: list[str], excludes: list[str] | None = None, *, own_only: bool | None = None):
    """Top-level (path, name, lstat) in each root. Reparse points and excluded names dropped.
    On Linux shared /tmp, defaults to own_only=True so other users' files are skipped."""
    if own_only is None:
        own_only = IS_LINUX
    my_uid = os.geteuid() if (own_only and hasattr(os, "geteuid")) else None
    matcher = Matcher(DEFAULT_EXCLUDES + list(excludes or []))
    for root in roots:
        try:
            it = os.scandir(root)
        except OSError:
            continue
        with it:
            for e in it:
                if matcher.match(e.name, e.name):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if is_reparse_point(st):
                    continue
                if my_uid is not None and st.st_uid != my_uid:
                    continue
                yield e.path, e.name, st


def _measure_dir(path: str, *, own_only: bool | None = None) -> tuple[int, int, float, float]:
    """(files, bytes, oldest_mtime, newest_mtime) under path using disk_size + hardlink dedup."""
    if own_only is None:
        own_only = IS_LINUX
    my_uid = os.geteuid() if (own_only and hasattr(os, "geteuid")) else None
    files = size = 0
    oldest, newest = float("inf"), 0.0
    seen_inodes: set[tuple[int, int]] = set()
    for p, _rel, st in _walk(path, Matcher([]), _WalkStats(), None, 1):
        if my_uid is not None and st.st_uid != my_uid:
            continue
        files += 1
        sz = disk_size(p, st)
        if st.st_nlink > 1 and st.st_ino:
            ik = (st.st_dev, st.st_ino)
            if ik in seen_inodes:
                sz = 0
            else:
                seen_inodes.add(ik)
        size += sz
        oldest = min(oldest, st.st_mtime)
        newest = max(newest, st.st_mtime)
    return files, size, (0.0 if files == 0 else oldest), newest


def _add_sessions(snap: Snapshot, roots: list[str]) -> None:
    """Each Claude Code session in %TEMP%\\claude becomes the family claude:<project>/<id>, so a
    session that grows by gigabytes is named in alerts like any temp folder."""
    from yuma.scratch import find_sessions, scratch_root

    root = scratch_root(roots)
    if root is None:
        return
    snap.sessions = find_sessions(root)
    for s in snap.sessions:
        name = f"claude:{s.project}/{s.id[:8]}"
        snap.families[name] = FamilyStat(family=name, entries=1, files=s.files, bytes=s.bytes,
                                         oldest=s.last_active, newest=s.last_active, sample=s.path)


def _effective_workers(roots: list[str], requested: int, jobs: int) -> int:
    """Avoid turning a full scan into an I/O storm, especially on removable/network volumes."""
    cap = 8
    if os.name == "nt":
        kinds = {drive_type(os.path.splitdrive(os.path.abspath(r))[0] + "\\") for r in roots if r}
        cap = 4 if kinds and kinds <= {DRIVE_FIXED} else 2
    return max(1, min(requested, cap, max(1, jobs)))


def take_snapshot(roots: list[str] | None = None, full: bool = True, excludes: list[str] | None = None,
                  workers: int = 8, now: float | None = None) -> Snapshot:
    roots = roots if roots is not None else temp_roots()
    snap = Snapshot(ts=now if now is not None else time.time(), full=full)
    try:
        du = shutil.disk_usage(roots[0] if roots else ".")
        snap.free_bytes, snap.disk_bytes = du.free, du.total
    except OSError:
        pass

    entries = list(list_entries(roots, excludes))
    measured: dict[str, tuple[int, int, float, float]] = {}
    if full:
        dirs = [p for p, _n, st in entries if statmod.S_ISDIR(st.st_mode)]
        n_workers = io_threads(_effective_workers(roots, workers, len(dirs))) if dirs else 1
        if n_workers <= 1:
            for path in dirs:
                measured[path] = _measure_dir(path)
        else:
            with ThreadPoolExecutor(max_workers=n_workers) as pool:
                for path, res in zip(dirs, pool.map(_measure_dir, dirs)):
                    measured[path] = res

    if full:
        _add_sessions(snap, roots)

    for path, name, st in entries:
        fname = family_of(name)
        fam = snap.families.get(fname)
        if fam is None:
            fam = snap.families[fname] = FamilyStat(family=fname, sample=name)
        fam.entries += 1
        if statmod.S_ISDIR(st.st_mode):
            files, size, old, new = measured.get(path, (0, 0, 0.0, 0.0))
            old, new = (old or st.st_mtime), max(new, st.st_mtime)
        else:
            files, size, old, new = 1, st.st_size, st.st_mtime, st.st_mtime
        fam.files += files
        fam.bytes += size
        fam.oldest = old if fam.oldest == 0 else min(fam.oldest, old)
        fam.newest = max(fam.newest, new)
    return snap
