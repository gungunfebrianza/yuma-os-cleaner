"""Build output and caches that their tools rebuild on their own, and big Claude Code task output.

Folders:   Cargo `target` (and anything else carrying a CACHEDIR.TAG), Next.js `.next`,
           `node_modules\\.cache`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`.
Files:     `<session>\\tasks\\*.output` of Claude Code background tasks, from a size up.

They are looked for under the temp roots (Claude Code scratch included, live sessions too: a
build folder can go while its session goes on) and under any folder given with --path. Nothing
is touched while it is still being written (newer than the idle window) or a process uses it.
"""
import os
import stat as statmod
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from yuma.cleaner import is_reparse_point
from yuma.live import Proc, folder_stats, users_many
from yuma.scratch import SESSION_RE, scratch_root
from yuma.platforms import io_threads

CACHEDIR_SIGNATURE = b"Signature: 8a477f597d28d172789f06886806bc55"
NAMED = {
    ".next": "next.js build",
    "__pycache__": "python bytecode",
    ".pytest_cache": "pytest cache",
    ".mypy_cache": "mypy cache",
    ".ruff_cache": "ruff cache",
}
SKIP = {".git", ".hg", ".svn"}
TASK_OUTPUT_MB = 50
# Rebuild-cost tiers so users can clean instant/fast caches while sparing heavy multi-minute builds
COST_ORDER = {"instant": 0, "fast": 1, "heavy": 2}
KIND_COST = {
    "python bytecode": "instant",
    "pytest cache": "instant",
    "ruff cache": "instant",
    "task output": "instant",
    "mypy cache": "fast",
    "next.js build": "fast",
    "node_modules cache": "fast",
    "cache (CACHEDIR.TAG)": "fast",
    "cargo target": "heavy",
}


def cost_of(kind: str, nbytes: int = 0) -> str:
    tier = KIND_COST.get(kind, "fast")
    if kind == "cargo target" and nbytes < 250 * 1024**2:
        return "fast"
    return tier


@dataclass
class Build:
    path: str
    kind: str
    bytes: int
    files: int
    newest: float
    is_file: bool = False
    newest_files: list[str] = field(default_factory=list, repr=False)
    users: list[str] = field(default_factory=list)
    cost: str = ""

    def __post_init__(self) -> None:
        if not self.cost:
            self.cost = cost_of(self.kind, self.bytes)


def _cachedir_tagged(path: str) -> bool:
    try:
        with open(os.path.join(path, "CACHEDIR.TAG"), "rb") as f:
            return f.read(len(CACHEDIR_SIGNATURE)) == CACHEDIR_SIGNATURE
    except OSError:
        return False


def _measure(path: str, kind: str) -> Build | None:
    fs = folder_stats(path, depth=1, keep_newest=16, track_parts=False)
    return Build(path, kind, fs.bytes, fs.files, fs.newest, newest_files=fs.newest_files) if fs.files else None


def _search(start: str, skip: set[str]) -> list[Build]:
    """Depth-first from one folder. A folder's own listing tells whether it carries a CACHEDIR.TAG,
    so no file is opened unless the tag is there. Matches are not searched further."""
    found: list[Build] = []
    name = os.path.basename(start)
    if name in NAMED or name == "node_modules":  # the start folder itself is a match
        path, kind = (start, NAMED[name]) if name in NAMED else (os.path.join(start, ".cache"), "node_modules cache")
        b = _measure(path, kind) if os.path.isdir(path) else None
        return [b] if b else []
    stack = [start]
    while stack:
        path = stack.pop()
        try:
            with os.scandir(path) as it:
                entries = list(it)
        except OSError:
            continue
        if any(e.name == "CACHEDIR.TAG" for e in entries) and _cachedir_tagged(path):
            kind = "cargo target" if os.path.basename(path) == "target" or any(
                e.name == ".rustc_info.json" for e in entries) else "cache (CACHEDIR.TAG)"
            b = _measure(path, kind)
            found += [b] if b else []
            continue
        for e in entries:
            try:
                # is_dir() comes free from the listing (d_type / find data); only folders pay for a
                # stat, needed to spot junctions. Files were one syscall each on macOS and Linux.
                if not e.is_dir(follow_symlinks=False) or e.name in SKIP:
                    continue
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if not statmod.S_ISDIR(st.st_mode) or is_reparse_point(st):
                continue
            if os.path.normcase(e.path) in skip:
                continue
            if e.name in NAMED:
                b = _measure(e.path, NAMED[e.name])
                found += [b] if b else []
            elif e.name == "node_modules":
                cache = os.path.join(e.path, ".cache")
                if os.path.isdir(cache):
                    b = _measure(cache, "node_modules cache")
                    found += [b] if b else []
            else:
                stack.append(e.path)
    return found


def find_builds(roots: list[str], skip_under: list[str] | None = None, workers: int = 8) -> list[Build]:
    """Rebuildable folders under the roots, searched in parallel per top-level folder; node_modules
    is only looked into for its .cache. Folders in skip_under (already going whole) are left out."""
    skip = {os.path.normcase(p) for p in (skip_under or [])}
    starts = []
    for root in roots:
        for d in _dirs(root):
            if os.path.normcase(d) not in skip and os.path.basename(d) not in SKIP:
                starts.append(d)
    if not starts:
        return []
    out: list[Build] = []
    n_workers = io_threads(workers)
    if n_workers <= 1:
        for s in starts:
            out += _search(s, skip)
    else:
        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            for found in pool.map(lambda s: _search(s, skip), starts):
                out += found
    return out


def find_task_outputs(roots: list[str], min_mb: float = TASK_OUTPUT_MB) -> list[Build]:
    """Background-task output files of Claude Code sessions, from min_mb up."""
    root = scratch_root(roots)
    if root is None:
        return []
    out = []
    for proj in _dirs(root):
        for sess in _dirs(proj):
            if not SESSION_RE.match(os.path.basename(sess)):
                continue
            try:
                with os.scandir(os.path.join(sess, "tasks")) as it:
                    entries = list(it)
            except OSError:
                continue
            for e in entries:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if statmod.S_ISREG(st.st_mode) and e.name.endswith(".output") and st.st_size >= min_mb * 1024**2:
                    out.append(Build(e.path, "task output", st.st_size, 1, st.st_mtime, is_file=True,
                                     newest_files=[e.path]))
    return out


def _dirs(path: str) -> list[str]:
    out: list[str] = []
    try:
        with os.scandir(path) as it:
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False) and not is_reparse_point(e.stat(follow_symlinks=False)):
                        out.append(e.path)
                except OSError:
                    continue
    except OSError:
        return []
    return out


def filter_builds(builds: list[Build], *, max_cost: str | None = None,
                  keep_recent_projects: int = 0) -> tuple[list[Build], list[Build]]:
    """Filter removable builds by rebuild-cost ceiling and/or keep the N most recently touched
    parent project folders intact. Returns (kept_for_removal, spared)."""
    max_rank = COST_ORDER.get(max_cost, 99) if max_cost else 99
    spared: list[Build] = []
    eligible: list[Build] = []
    for b in builds:
        if COST_ORDER.get(b.cost, 1) > max_rank:
            spared.append(b)
        else:
            eligible.append(b)
    if keep_recent_projects > 0 and eligible:
        by_proj: dict[str, float] = {}
        for b in eligible:
            proj = os.path.dirname(b.path)
            by_proj[proj] = max(by_proj.get(proj, 0.0), b.newest)
        protected = {p for p, _t in sorted(by_proj.items(), key=lambda kv: -kv[1])[:keep_recent_projects]}
        final: list[Build] = []
        for b in eligible:
            if os.path.dirname(b.path) in protected:
                spared.append(b)
            else:
                final.append(b)
        return final, spared
    return eligible, spared


def split(builds: list[Build], idle_minutes: float, procs: list[Proc] | None, now: float | None = None):
    """(removable, busy): busy ones were written within the idle window or are in use."""
    cutoff = (now if now is not None else time.time()) - idle_minutes * 60
    old = [b for b in builds if b.newest < cutoff]
    busy = [b for b in builds if b.newest >= cutoff]
    # a file counts as used when it is open or named in a command line (`tail -f x.output` reads
    # without holding a handle Restart Manager reports)
    for b, users in zip(old, users_many([(b.path, b.newest_files) for b in old], procs)):
        b.users = users
    return [b for b in old if not b.users], busy + [b for b in old if b.users]
