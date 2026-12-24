"""Dependency folders of projects nobody touched for weeks: node_modules and Python virtualenvs.

`yuma builds` removes what a build rebuilds on its own (target/, .next, caches). A whole
node_modules or .venv is one step further: `npm install` / `pip install -r requirements.txt`
brings it back, but it takes a network and a minute. Worth it for a project untouched for two
months that holds 1.4 GB of dependencies; not for the one you are working on. So each one is
ranked by size times days idle, where idle is the project's last sign of life: its git index
or HEAD, or any file at the top of the project (the dependency folder itself does not count).
"""
import os
import stat as statmod
import time
from dataclasses import dataclass, field

DEFAULT_ROOTS = ("~/code", "~/Code", "~/projects", "~/Projects", "~/src", "~/dev", "~/Developer", "~/repos",
                 "~/workspace", "~/git", "~/source/repos")
MAX_DEPTH = 5
SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", ".tox", ".nox", "target",
                       "dist", "build", ".next", ".cache", "__pycache__", "Library", "AppData", ".Trash"})
_REINSTALL = {"node_modules": "npm/pnpm/yarn install", "venv": "python -m venv && pip install -r requirements.txt"}


@dataclass
class DepFolder:
    path: str
    project: str
    kind: str  # node_modules | venv
    bytes: int
    files: int
    last_active: float  # the project's newest sign of life
    newest: float  # newest write inside the dependency folder itself
    newest_files: list[str] = field(default_factory=list, repr=False)
    users: list[str] = field(default_factory=list)

    @property
    def idle_days(self) -> float:
        return max(0.0, (time.time() - max(self.last_active, self.newest)) / 86400)

    @property
    def score(self) -> float:
        return self.bytes * self.idle_days

    @property
    def reinstall(self) -> str:
        return _REINSTALL[self.kind]


def default_roots() -> list[str]:
    return [p for p in (os.path.expanduser(r) for r in DEFAULT_ROOTS) if os.path.isdir(p)]


def _is_venv(path: str) -> bool:
    return os.path.isfile(os.path.join(path, "pyvenv.cfg"))


def project_activity(project: str, skip: str) -> float:
    """Newest mtime among the project's git state and its top-level entries other than skip."""
    newest = 0.0
    for rel in (".git/index", ".git/HEAD", ".git/logs/HEAD", ".git/FETCH_HEAD"):
        try:
            newest = max(newest, os.stat(os.path.join(project, rel)).st_mtime)
        except OSError:
            pass
    try:
        with os.scandir(project) as it:
            for e in it:
                if e.path == skip or e.name == ".git":
                    continue
                try:
                    newest = max(newest, e.stat(follow_symlinks=False).st_mtime)
                except OSError:
                    pass
    except OSError:
        pass
    return newest


def find(roots: list[str], max_depth: int = MAX_DEPTH) -> list[DepFolder]:
    """node_modules and virtualenv folders under roots (not inside another one), measured."""
    from yuma.cleaner import is_reparse_point
    from yuma.live import folder_stats

    found: list[DepFolder] = []
    seen: set[str] = set()
    stack = [(os.path.abspath(r), 0) for r in roots]
    while stack:
        cur, depth = stack.pop()
        try:
            it = os.scandir(cur)
        except OSError:
            continue
        with it:
            entries = list(it)
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if not statmod.S_ISDIR(st.st_mode) or is_reparse_point(st):
                continue
            kind = "node_modules" if e.name == "node_modules" else (
                "venv" if e.name in (".venv", "venv", "env", ".env") and _is_venv(e.path) else None)
            if kind:
                real = os.path.realpath(e.path)
                if real in seen:
                    continue
                seen.add(real)
                fs = folder_stats(e.path, depth=1, keep_newest=16, track_parts=False)
                found.append(DepFolder(e.path, cur, kind, fs.bytes, fs.files, project_activity(cur, e.path),
                                       fs.newest, fs.newest_files))
                continue
            if depth < max_depth and e.name not in SKIP_DIRS and not e.name.startswith("."):
                stack.append((e.path, depth + 1))
    return found


def split(items: list[DepFolder], idle_days: float, procs) -> tuple[list[DepFolder], list[DepFolder]]:
    """(removable, kept): idle long enough and nobody using the folder (open files, working dir, argv)."""
    from yuma.live import users_many

    cutoff = time.time() - idle_days * 86400
    old = [d for d in items if max(d.last_active, d.newest) < cutoff]
    for d, users in zip(old, users_many([(d.path, d.newest_files) for d in old], procs)):
        d.users = users
    ok = [d for d in old if not d.users]
    return ok, [d for d in items if d not in ok]
