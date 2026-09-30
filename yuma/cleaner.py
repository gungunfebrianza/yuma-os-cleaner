"""Safe file scanning and deletion for a Target. Dry-run by default."""
import fnmatch
import glob
import os
import shutil
import stat as statmod
import time
from dataclasses import dataclass, field

from yuma.audit import AuditLogger
from yuma.quarantine import Quarantine
from yuma.targets import Target

FILE_ATTRIBUTE_REPARSE_POINT = 0x400

# Never touched, on top of user excludes. Live app session dirs living in %TEMP%.
DEFAULT_EXCLUDES = ["claude"]


@dataclass
class CleanResult:
    target: str
    scanned: int = 0
    deleted: int = 0
    skipped_locked: int = 0
    skipped_age: int = 0
    skipped_excluded: int = 0
    skipped_links: int = 0
    bytes_freed: int = 0
    quarantined: bool = False
    roots: list[str] = field(default_factory=list)
    # top-level subfolder (relative to its root) -> {"count", "bytes", "oldest", "newest"}
    breakdown: dict[str, dict] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def is_reparse_point(st: os.stat_result) -> bool:
    """Symlink or Windows junction/mount point: never followed."""
    if statmod.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def is_excluded(rel_path: str, patterns: list[str]) -> bool:
    """Pattern without a path separator matches any path component; otherwise matches the
    whole path relative to the scan root. Case-insensitive."""
    rel = rel_path.replace("/", "\\").lower()
    parts = rel.split("\\")
    for pat in patterns:
        p = pat.replace("/", "\\").lower()
        if "\\" in p:
            if fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(rel, p.rstrip("\\") + "\\*"):
                return True
        elif any(fnmatch.fnmatchcase(part, p) for part in parts):
            return True
    return False


class _WalkStats:
    def __init__(self):
        self.skipped_links = 0
        self.skipped_excluded = 0


def _walk(root: str, excludes: list[str], ws: _WalkStats):
    """Yield (path, rel_path, lstat) for files under root. Never descends into or yields
    reparse points, so every yielded path is physically inside root."""
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            it = os.scandir(current)
        except OSError:
            continue
        with it:
            for entry in it:
                rel = os.path.relpath(entry.path, root)
                if is_excluded(rel, excludes):
                    ws.skipped_excluded += 1
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if is_reparse_point(st):
                    ws.skipped_links += 1
                    continue
                if statmod.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
                elif statmod.S_ISREG(st.st_mode):
                    yield entry.path, rel, st


def _iter_files(pattern: str, excludes: list[str], ws: _WalkStats, roots_out: list[str]):
    expanded = os.path.expandvars(pattern)
    for matched in glob.glob(expanded):
        try:
            st = os.lstat(matched)
        except OSError:
            continue
        if statmod.S_ISDIR(st.st_mode) or is_reparse_point(st):
            # A root that is itself a junction is resolved once, so the user sees where it points.
            root = os.path.realpath(matched)
            if not os.path.isdir(root):
                continue
            roots_out.append(root)
            yield from _walk(root, excludes, ws)
        elif statmod.S_ISREG(st.st_mode):
            rel = os.path.basename(matched)
            if is_excluded(rel, excludes):
                ws.skipped_excluded += 1
                continue
            yield matched, rel, st


def _record_breakdown(result: CleanResult, rel: str, st: os.stat_result) -> None:
    top = rel.split("\\", 1)[0] if "\\" in rel else "(files in root)"
    b = result.breakdown.setdefault(top, {"count": 0, "bytes": 0, "oldest": st.st_mtime, "newest": st.st_mtime})
    b["count"] += 1
    b["bytes"] += st.st_size
    b["oldest"] = min(b["oldest"], st.st_mtime)
    b["newest"] = max(b["newest"], st.st_mtime)


def clean_target(
    target: Target,
    min_age_days: int,
    dry_run: bool,
    audit_logger: AuditLogger | None = None,
    excludes: list[str] | None = None,
    quarantine: Quarantine | None = None,
) -> CleanResult:
    result = CleanResult(target=target.name, quarantined=quarantine is not None)
    cutoff = time.time() - min_age_days * 86400
    all_excludes = DEFAULT_EXCLUDES + list(excludes or [])
    ws = _WalkStats()

    for pattern in target.paths:
        for fpath, rel, st in _iter_files(pattern, all_excludes, ws, result.roots):
            result.scanned += 1

            if st.st_mtime > cutoff:
                result.skipped_age += 1
                continue

            if dry_run:
                result.deleted += 1
                result.bytes_freed += st.st_size
                _record_breakdown(result, rel, st)
                continue

            try:
                if quarantine is not None:
                    quarantine.stash(target.name, fpath, st.st_size)
                else:
                    os.remove(fpath)
                result.deleted += 1
                result.bytes_freed += st.st_size
                if audit_logger:
                    audit_logger.log_delete(target.name, fpath, st.st_size)
            except PermissionError:
                result.skipped_locked += 1
            except (OSError, shutil.Error) as e:
                result.errors.append(f"{fpath}: {e}")

    result.skipped_links = ws.skipped_links
    result.skipped_excluded = ws.skipped_excluded
    result.roots = sorted(set(result.roots))
    return result
