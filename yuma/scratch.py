"""Claude Code session scratch in %TEMP%\\claude, laid out as <project>\\<session-uuid>\\...

The temp clean always skips it, because live sessions write there. This module removes whole
sessions that saw no activity for a while, never part of one, and never a folder that is not a
session (bundled-skills, bash-edit-diff and other Claude Code internals are left alone).

A session is live, and never removed, while a process has one of its newest files open or works
inside it. Otherwise it is idle once nothing was written for the idle window: not to its scratch
folder and not to its transcript (~/.claude/projects/<project>/<session>.jsonl), which every turn
of a conversation updates even when the turn writes no scratch file.
"""
import fnmatch
import os
import re
import stat as statmod
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from yuma.cleaner import is_reparse_point
from yuma.live import Proc, folder_stats, users_many
from yuma.paths import temp_roots
from yuma.targets import Target
from yuma.platforms import io_threads

SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


@dataclass
class Session:
    project: str
    path: str
    bytes: int
    files: int
    last_active: float  # newest mtime of the session folder, anything in it, or its transcript
    newest_files: list[str] = field(default_factory=list)
    parts: dict[str, int] = field(default_factory=dict)  # e.g. scratchpad\p51 -> bytes
    users: list[str] = field(default_factory=list)  # processes using it, filled by mark_live

    @property
    def id(self) -> str:
        return os.path.basename(self.path)

    @property
    def live(self) -> bool:
        return bool(self.users)

    def biggest(self, n: int = 2) -> list[tuple[str, int]]:
        return sorted(self.parts.items(), key=lambda kv: -kv[1])[:n]


def _scratch_names() -> list[str]:
    """%TEMP%\\claude on Windows; on macOS and Linux Claude Code uses <tmp>/claude-<uid>."""
    names = ["claude"]
    if hasattr(os, "getuid"):
        names.append(f"claude-{os.getuid()}")
    return names


def scratch_root(roots: list[str] | None = None) -> str | None:
    for r in roots if roots is not None else temp_roots():
        for name in _scratch_names():
            p = os.path.join(r, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if statmod.S_ISDIR(st.st_mode) and not is_reparse_point(st):
                return p
    return None


def transcripts_dir() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
    return Path(base) / "projects"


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


def _transcript_mtime(project: str, session: str, base: Path | None) -> float:
    try:
        return os.stat((base or transcripts_dir()) / project / f"{session}.jsonl").st_mtime
    except OSError:
        return 0.0


def find_sessions(root: str, transcripts: Path | None = None, workers: int = 8) -> list[Session]:
    """Every session folder, measured in parallel (listing folders is I/O bound)."""
    found = [(proj.name, s.name, s.path) for proj in _real_dirs(root) for s in _real_dirs(proj.path)
             if SESSION_RE.match(s.name)]

    def measure(item: tuple[str, str, str]) -> Session:
        project, sid, path = item
        fs = folder_stats(path, depth=2)
        last = max(fs.newest, _transcript_mtime(project, sid, transcripts))
        return Session(project, path, fs.bytes, fs.files, last, fs.newest_files, fs.parts)

    if len(found) <= 1 or workers <= 1:
        return [measure(i) for i in found]
    with ThreadPoolExecutor(max_workers=min(io_threads(workers), len(found))) as pool:
        return list(pool.map(measure, found))


def mark_live(sessions: list[Session], procs: list[Proc] | None) -> None:
    for s, users in zip(sessions, users_many([(s.path, s.newest_files) for s in sessions], procs)):
        s.users = users


def idle_cutoff(now: float, min_age_days: float = 3, min_idle_hours: float | None = None) -> float:
    return now - (min_idle_hours * 3600 if min_idle_hours is not None else min_age_days * 86400)


def split(sessions: list[Session], min_age_days: float, now: float | None = None,
          min_idle_hours: float | None = None):
    """(idle, active): idle sessions had nothing written for the window and nobody uses them."""
    cutoff = idle_cutoff(now if now is not None else time.time(), min_age_days, min_idle_hours)
    idle = [s for s in sessions if s.last_active < cutoff and not s.live]
    active = [s for s in sessions if s.last_active >= cutoff or s.live]
    return idle, active


def _project_match(name: str, pattern: str) -> bool:
    """`amso` matches the folder D--Day-One-Claude-Code-amso; globs match the whole folder name."""
    n, p = name.lower(), pattern.lower()
    if any(c in p for c in "*?["):
        return fnmatch.fnmatchcase(n, p)
    return n == p or n.endswith("-" + p)


def select(sessions: list[Session], projects: list[str] | None = None, ids: list[str] | None = None,
           exclude: list[str] | None = None) -> list[Session]:
    """Narrow by project (name or glob), session id prefix, and excluded id prefixes."""
    out = sessions
    if projects:
        out = [s for s in out if any(_project_match(s.project, p) for p in projects)]
    if ids:
        out = [s for s in out if any(s.id.lower().startswith(i.lower()) for i in ids)]
    if exclude:
        out = [s for s in out if not any(s.id.lower().startswith(i.lower()) for i in exclude)]
    return out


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
