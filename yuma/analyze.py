"""One read-only walk of the temp roots for the report: age histogram, size tree, excluded audit.

Junction-safe (reuses the cleaner walk). Top-level entries are measured in parallel. Excluded
entries are measured too, but kept out of the age histogram and tree: they are never cleaned, so
they are reported separately (an exclude that grows unnoticed is the point of that audit).
"""
import os
import stat as statmod
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from yuma.cleaner import DEFAULT_EXCLUDES, Matcher, _walk, _WalkStats, disk_size, is_reparse_point
from yuma.families import family_of
from yuma.platforms import io_threads

DAY = 86400
# (label, lower bound in days, upper bound in days); the last bucket is open ended
BUCKETS = [("< 1 day", 0, 1), ("1-7 days", 1, 7), ("7-30 days", 7, 30), ("30 days-1 year", 30, 365),
           ("1 year+", 365, float("inf"))]
TREE_FAMILIES = 40
TREE_ENTRIES_PER_FAMILY = 12
TREE_CHILDREN = 8
TREE_DEEP_ENTRIES = 20  # biggest entries that get their sub-folders listed


@dataclass
class AgeBucket:
    label: str
    files: int = 0
    bytes: int = 0


@dataclass
class ExcludedEntry:
    name: str
    bytes: int
    files: int
    matched_by: str  # the pattern that hid it


@dataclass
class Analysis:
    ts: float
    roots: list[str]
    ages: list[AgeBucket] = field(default_factory=list)
    tree: dict = field(default_factory=dict)  # {"name", "bytes", "files", "children": [...]}
    excluded: list[ExcludedEntry] = field(default_factory=list)
    links_skipped: int = 0
    total_bytes: int = 0
    total_files: int = 0

    def bytes_older_than(self, days: float) -> int:
        """Bytes in files at least `days` old. Exact at bucket edges (1, 7, 30, 365), else rounded
        down to the nearest edge, so it never overstates what is safe to clean."""
        return sum(b.bytes for b, (_l, lo, _hi) in zip(self.ages, BUCKETS) if lo >= days)


def _bucket_index(age_days: float) -> int:
    for i, (_l, lo, hi) in enumerate(BUCKETS):
        if lo <= age_days < hi:
            return i
    return len(BUCKETS) - 1


def _measure_entry(args: tuple[str, str, bool, float]):
    """Returns (path, name, is_dir, files, bytes, bucket_files, bucket_bytes, children, links)."""
    path, name, is_dir, now = args
    nb = len(BUCKETS)
    bf, bb = [0] * nb, [0] * nb
    children: dict[str, list[int]] = {}
    files = size = 0
    ws = _WalkStats()
    try:
        st0 = os.lstat(path)
    except OSError:
        return path, name, is_dir, 0, 0, bf, bb, {}, 0
    if not is_dir:
        sz = disk_size(path, st0)
        i = _bucket_index(max(0.0, (now - st0.st_mtime) / DAY))
        bf[i], bb[i] = 1, sz
        return path, name, False, 1, sz, bf, bb, {}, 0
    seen_inodes: set[tuple[int, int]] = set()
    for fpath, rel, st in _walk(path, Matcher([]), ws, None, 1):
        files += 1
        sz = disk_size(fpath, st)
        if st.st_nlink > 1 and st.st_ino:
            ik = (st.st_dev, st.st_ino)
            if ik in seen_inodes:
                sz = 0
            else:
                seen_inodes.add(ik)
        size += sz
        i = _bucket_index(max(0.0, (now - st.st_mtime) / DAY))
        bf[i] += 1
        bb[i] += sz
        # _walk normalizes relative paths with "\\" across platforms
        top = rel.split("\\", 1)[0] if "\\" in rel else (rel.split("/", 1)[0] if "/" in rel else "(files in folder)")
        c = children.setdefault(top, [0, 0])
        c[0] += 1
        c[1] += sz
    return path, name, True, files, size, bf, bb, children, ws.skipped_links


def _node(name: str, nbytes: int, nfiles: int, children: list | None = None) -> dict:
    n = {"name": name, "bytes": nbytes, "files": nfiles}
    if children:
        n["children"] = children
    return n


def analyze(roots: list[str], excludes: list[str] | None = None, workers: int = 8,
            now: float | None = None) -> Analysis:
    now = now if now is not None else time.time()
    out = Analysis(ts=now, roots=list(roots), ages=[AgeBucket(label) for label, _l, _h in BUCKETS])
    patterns = DEFAULT_EXCLUDES + list(excludes or [])
    matcher = Matcher(patterns)
    per_pattern = [(p, Matcher([p])) for p in patterns]

    jobs, hidden = [], {}
    for root in roots:
        try:
            it = os.scandir(root)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if is_reparse_point(st):
                    out.links_skipped += 1
                    continue
                args = (e.path, e.name, statmod.S_ISDIR(st.st_mode), now)
                if matcher.match(e.name, e.name):
                    hidden[e.path] = next((p for p, m in per_pattern if m.match(e.name, e.name)), "?")
                    jobs.append(args)
                else:
                    jobs.append(args)

    fam_nodes: dict[str, list[tuple[str, int, int, dict]]] = {}
    n_workers = io_threads(workers)
    if n_workers <= 1:
        results = (_measure_entry(j) for j in jobs)
    else:
        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            results = list(pool.map(_measure_entry, jobs))
    for path, name, is_dir, files, size, bf, bb, children, links in results:
            out.links_skipped += links
            if path in hidden:
                out.excluded.append(ExcludedEntry(name, size, files, hidden[path]))
                continue
            for i in range(len(BUCKETS)):
                out.ages[i].files += bf[i]
                out.ages[i].bytes += bb[i]
            out.total_bytes += size
            out.total_files += files
            fam_nodes.setdefault(family_of(name), []).append((name, size, files, children))

    deep = {n for n, *_ in sorted((x for v in fam_nodes.values() for x in v), key=lambda x: -x[1])
            [:TREE_DEEP_ENTRIES]}
    fams = []
    for fam, entries in fam_nodes.items():
        entries.sort(key=lambda x: -x[1])
        kids = []
        for name, size, files, children in entries[:TREE_ENTRIES_PER_FAMILY]:
            sub = None
            if name in deep and children:
                ranked = sorted(children.items(), key=lambda kv: -kv[1][1])[:TREE_CHILDREN]
                sub = [_node(n, b, f) for n, (f, b) in ranked]
            kids.append(_node(name, size, files, sub))
        rest = entries[TREE_ENTRIES_PER_FAMILY:]
        if rest:
            kids.append(_node(f"({len(rest)} more)", sum(x[1] for x in rest), sum(x[2] for x in rest)))
        fams.append(_node(fam, sum(x[1] for x in entries), sum(x[2] for x in entries), kids))
    fams.sort(key=lambda n: -n["bytes"])
    if len(fams) > TREE_FAMILIES:  # thousands of one-off names would bloat the page for no insight
        rest = fams[TREE_FAMILIES:]
        fams = fams[:TREE_FAMILIES] + [_node(f"({len(rest)} smaller families)", sum(n["bytes"] for n in rest),
                                             sum(n["files"] for n in rest))]
    out.tree = _node("temp", out.total_bytes, out.total_files, fams)
    out.excluded.sort(key=lambda e: -e.bytes)
    return out
