"""Package-manager caches (npm, pip, uv, pnpm, yarn).

Cleared with each tool's own command, never by deleting files: the tools keep indexes and
links into these folders that a partial delete would leave pointing at nothing. Freed space is
the cache folder's size before minus after, so whatever other programs write to the disk in the
meantime is not counted."""
import os
import shutil
import subprocess
from dataclasses import dataclass

from yuma.cleaner import tree_stats

CLEAR_TIMEOUT_S = 3600  # pnpm store prune can take many minutes on a big store


@dataclass
class DevCache:
    name: str
    tool: str  # executable name on PATH (or a full path)
    clear_args: list[str]
    default_dir: str  # %VAR% path
    env: str | None = None  # environment variable that moves the cache
    note: str = ""

    def cache_dir(self) -> str:
        if self.env and os.environ.get(self.env):
            return os.environ[self.env]
        return os.path.expandvars(self.default_dir)


CACHES: dict[str, DevCache] = {
    "npm": DevCache("npm", "npm", ["cache", "clean", "--force"], r"%LOCALAPPDATA%\npm-cache",
                    env="npm_config_cache", note="_npx and _logs are kept"),
    "pip": DevCache("pip", "pip", ["cache", "purge"], r"%LOCALAPPDATA%\pip\cache", env="PIP_CACHE_DIR"),
    "uv": DevCache("uv", "uv", ["cache", "clean"], r"%LOCALAPPDATA%\uv\cache", env="UV_CACHE_DIR"),
    "pnpm": DevCache("pnpm", "pnpm", ["store", "prune"], r"%LOCALAPPDATA%\pnpm\store",
                     note="only packages no project links to"),
    "yarn": DevCache("yarn", "yarn", ["cache", "clean"], r"%LOCALAPPDATA%\Yarn\Cache", env="YARN_CACHE_FOLDER"),
}


@dataclass
class CacheStatus:
    cache: DevCache
    path: str
    bytes: int
    tool_path: str | None

    @property
    def clearable(self) -> bool:
        return self.tool_path is not None and self.bytes > 0


@dataclass
class ClearResult:
    name: str
    bytes_before: int
    bytes_after: int
    ok: bool
    detail: str  # last output line, or why it failed

    @property
    def freed(self) -> int:
        return max(0, self.bytes_before - self.bytes_after)


def select(only: str | None) -> list[DevCache]:
    if not only:
        return list(CACHES.values())
    names = [n.strip().lower() for n in only.split(",") if n.strip()]
    unknown = [n for n in names if n not in CACHES]
    if unknown:
        raise ValueError(f"Unknown cache(s): {', '.join(unknown)}. Available: {', '.join(CACHES)}")
    return [CACHES[n] for n in names]


def survey(caches: list[DevCache]) -> list[CacheStatus]:
    """Caches whose folder exists or whose tool is installed."""
    out = []
    for c in caches:
        path = c.cache_dir()
        tool = shutil.which(c.tool)
        exists = os.path.isdir(path)
        if exists or tool:
            out.append(CacheStatus(c, path, tree_stats(path)[0] if exists else 0, tool))
    return out


def clear(status: CacheStatus) -> ClearResult:
    c = status.cache
    try:
        proc = subprocess.run([status.tool_path, *c.clear_args], capture_output=True, text=True,
                              errors="replace", stdin=subprocess.DEVNULL, timeout=CLEAR_TIMEOUT_S)
        ok = proc.returncode == 0
        lines = [ln.strip() for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
        detail = lines[-1] if lines else ""
        if not ok:
            detail = f"exit {proc.returncode}: {detail}"
    except subprocess.TimeoutExpired:
        ok, detail = False, f"timed out after {CLEAR_TIMEOUT_S}s"
    except OSError as e:
        ok, detail = False, str(e)
    after = tree_stats(status.path)[0] if os.path.isdir(status.path) else 0
    return ClearResult(c.name, status.bytes, after, ok, detail)
