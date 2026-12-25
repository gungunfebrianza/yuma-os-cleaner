"""Temp folders nobody writes to any more, removed whole.

Test runs and tools leave big folders in %TEMP% (r42full, pubconc_repro_*) that are finished
within hours but still count as new for days, so the per-file age cutoff of `clean` (7 days)
does not reach them. A top-level folder is stale when nothing in it was written for the idle
window and no process uses it (see live.py). Its family (families.py) groups the repeats.
"""
import os
import stat as statmod
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from yuma.cleaner import is_reparse_point
from yuma.families import family_of
from yuma.live import Proc, folder_stats, users_many
from yuma.platforms import IS_LINUX, io_threads
from yuma.snapshot import list_entries
from yuma.targets import Target


@dataclass
class Folder:
    path: str
    name: str
    family: str
    bytes: int
    files: int
    newest: float
    newest_files: list[str] = field(default_factory=list, repr=False)
    users: list[str] = field(default_factory=list)
    unreadable: bool = False


def find_folders(roots: list[str], excludes: list[str] | None = None, workers: int = 8,
                 cache=None) -> list[Folder]:
    """Every top-level folder in the temp roots, measured. Claude Code scratch is excluded
    (`claude`, see scratch.py), as are reparse points.
    cache: a foldercache.FolderCache. Idle folders whose tree did not change since they were last
    measured are answered from it (reports and plans only: deletes always walk). The caller saves it."""
    dirs = [(p, n) for p, n, st in list_entries(roots, excludes) if statmod.S_ISDIR(st.st_mode)]
    if not dirs:
        return []

    def measure(d):
        if cache is not None:
            hit = cache.lookup(d[0])
            if hit is not None:
                return hit
            seen: list = []
            fs = folder_stats(d[0], depth=1, keep_newest=16, track_parts=False, dirs_out=seen)
            cache.store(d[0], fs, seen)
            return fs
        return folder_stats(d[0], depth=1, keep_newest=16, track_parts=False)

    n_workers = io_threads(workers)
    if n_workers <= 1:
        stats = [measure(d) for d in dirs]
    else:
        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            stats = list(pool.map(measure, dirs))
    return [Folder(p, n, family_of(n), fs.bytes, fs.files, fs.newest, fs.newest_files,
                   unreadable=fs.unreadable)
            for (p, n), fs in zip(dirs, stats)]


def split(folders: list[Folder], idle_hours: float, procs: list[Proc] | None, now: float | None = None,
          check_users: bool = True):
    """(stale, busy). Unreadable folders are kept in busy (never planned for non-elevated removal)
    and users are only looked up for readable folders old enough to be stale."""
    cutoff = (now if now is not None else time.time()) - idle_hours * 3600
    unreadable = [f for f in folders if f.unreadable]
    readable = [f for f in folders if not f.unreadable]
    old = [f for f in readable if f.newest < cutoff]
    busy = [f for f in readable if f.newest >= cutoff] + unreadable
    if check_users:
        for f, users in zip(old, users_many([(f.path, f.newest_files) for f in old], procs)):
            f.users = users
    return [f for f in old if not f.users], busy + [f for f in old if f.users]


def by_family(folders: list[Folder]) -> list[tuple[str, int, int]]:
    """(family, folders, bytes), biggest first."""
    agg: dict[str, list[int]] = {}
    for f in folders:
        a = agg.setdefault(f.family, [0, 0])
        a[0] += 1
        a[1] += f.bytes
    return sorted(((k, n, b) for k, (n, b) in agg.items()), key=lambda t: -t[2])


def target_for(folders: list[Folder]) -> Target:
    return Target("stale_temp", [f.path for f in folders], "Stale temp folders", literal=True,
                  default_excludes=False, own_only=IS_LINUX)


def remove_emptied(folders: list[Folder]) -> int:
    removed = 0
    for f in folders:
        try:
            st = os.lstat(f.path)
            if statmod.S_ISDIR(st.st_mode) and not is_reparse_point(st):
                os.rmdir(f.path)
                removed += 1
        except OSError:
            pass
    return removed
