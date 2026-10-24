"""Claude Code session scratch in %TEMP%\\claude, laid out as <project>\\<session-uuid>\\...

The temp clean always skips it, because live sessions write there. This module removes whole
sessions that saw no activity for N days, never part of one, and never a folder that is not a
session (bundled-skills, bash-edit-diff and other Claude Code internals are left alone)."""
import os
import re
import time
from dataclasses import dataclass

from yuma.cleaner import is_reparse_point, tree_stats
from yuma.paths import temp_roots
from yuma.targets import Target

SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


@dataclass
class Session:
    project: str
    path: str
    bytes: int
    files: int
    last_active: float  # newest mtime of the session folder or anything in it


def scratch_root(roots: list[str] | None = None) -> str | None:
    for r in roots if roots is not None else temp_roots():
        p = os.path.join(r, "claude")
        if os.path.isdir(p) and not is_reparse_point(os.lstat(p)):
            return p
    return None


def _real_dirs(path: str):
    try:
        it = os.scandir(path)
    except OSError:
        return
    with it:
        for entry in it:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if entry.is_dir(follow_symlinks=False) and not is_reparse_point(st):
                yield entry


def find_sessions(root: str) -> list[Session]:
    out = []
    for proj in _real_dirs(root):
        for s in _real_dirs(proj.path):
            if SESSION_RE.match(s.name):
                size, files, newest = tree_stats(s.path)
                out.append(Session(proj.name, s.path, size, files, newest))
    return out


def split(sessions: list[Session], min_age_days: int, now: float | None = None):
    """(idle, active): idle sessions had nothing written for min_age_days."""
    cutoff = (now if now is not None else time.time()) - min_age_days * 86400
    idle = [s for s in sessions if s.last_active < cutoff]
    active = [s for s in sessions if s.last_active >= cutoff]
    return idle, active


def target_for(sessions: list[Session]) -> Target:
    # The session folder is the scan root, so the "claude" default exclude would only hide
    # sub-folders that happen to share the name.
    return Target("claude_scratch", [s.path for s in sessions], "Idle Claude Code sessions",
                  literal=True, default_excludes=False)


def remove_emptied(sessions: list[Session]) -> int:
    """Remove session folders the clean left empty. os.rmdir refuses a non-empty folder, so a
    session that kept a locked file keeps its folder."""
    removed = 0
    for s in sessions:
        try:
            os.rmdir(s.path)
            removed += 1
        except OSError:
            pass
    return removed
