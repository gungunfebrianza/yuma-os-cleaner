"""Package-manager caches (npm, pip, uv, pnpm, yarn; Homebrew on macOS).

Cleared with each tool's own command, never by deleting files: the tools keep indexes and
links into these folders that a partial delete would leave pointing at nothing. Freed space is
the cache folder's size before minus after, so whatever other programs write to the disk in the
meantime is not counted."""
import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from yuma.cleaner import tree_stats
from yuma.paths import check_sandbox, state_dir
from yuma.platforms import IS_LINUX, IS_MAC, IS_WINDOWS, io_threads

CLEAR_TIMEOUT_S = 3600  # pnpm store prune can take many minutes on a big store
_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


@dataclass
class DevCache:
    name: str
    tool: str  # executable name on PATH (or a full path)
    clear_args: list[str]
    default_dir: str  # %VAR%, $VAR or ~ path
    env: str | None = None  # environment variable that moves the cache
    note: str = ""
    report_only: bool = False  # measured and shown, never cleared by yuma (e.g. downloaded models)

    def cache_dir(self) -> str:
        if self.env and os.environ.get(self.env):
            return os.environ[self.env]
        return os.path.expanduser(os.path.expandvars(self.default_dir))


def _where(windows: str, mac: str, linux: str | None = None) -> str:
    if IS_LINUX:
        return linux or mac
    return mac if IS_MAC else windows


def _xdg_cache(sub: str) -> str:
    """$XDG_CACHE_HOME/<sub>, ~/.cache/<sub> when unset (Linux)."""
    base = os.environ.get("XDG_CACHE_HOME")
    return os.path.join(base, sub) if base and os.path.isabs(base) else "~/.cache/" + sub


CACHES: dict[str, DevCache] = {
    "npm": DevCache("npm", "npm", ["cache", "clean", "--force"], _where(r"%LOCALAPPDATA%\npm-cache", "~/.npm"),
                    env="npm_config_cache", note="_npx and _logs are kept"),
    "pip": DevCache("pip", "pip", ["cache", "purge"], _where(r"%LOCALAPPDATA%\pip\cache", "~/Library/Caches/pip", _xdg_cache("pip")),
                    env="PIP_CACHE_DIR"),
    "uv": DevCache("uv", "uv", ["cache", "clean"], _where(r"%LOCALAPPDATA%\uv\cache", "~/.cache/uv", _xdg_cache("uv")),
                   env="UV_CACHE_DIR"),
    "pnpm": DevCache("pnpm", "pnpm", ["store", "prune"], _where(r"%LOCALAPPDATA%\pnpm\store", "~/Library/pnpm/store",
                                                     "~/.local/share/pnpm/store"),
                     note="only packages no project links to"),
    "yarn": DevCache("yarn", "yarn", ["cache", "clean"], _where(r"%LOCALAPPDATA%\Yarn\Cache", "~/Library/Caches/Yarn", _xdg_cache("yarn")),
                     env="YARN_CACHE_FOLDER"),
}
# Machine-learning stores: often the biggest folders on a GPU box (a DGX Spark fills with them).
# Shown so the space is accounted for, never cleared: these are downloads someone chose, not caches
# a tool rebuilds for free.
ML_STORES: dict[str, DevCache] = {
    "huggingface": DevCache("huggingface", "", [],
                            "$HF_HOME/hub" if os.environ.get("HF_HOME") else "~/.cache/huggingface/hub",
                            env="HF_HUB_CACHE",
                            note="downloaded models: review with `hf cache scan`, remove with `hf cache delete`",
                            report_only=True),
    "torch_hub": DevCache("torch_hub", "", [], "~/.cache/torch/hub", env="TORCH_HUB",
                          note="downloaded PyTorch hub models", report_only=True),
    "ollama": DevCache("ollama", "", [], "~/.ollama/models", env="OLLAMA_MODELS",
                       note="Ollama models: remove with `ollama rm <model>`", report_only=True),
}

if IS_MAC:
    CACHES["brew"] = DevCache("brew", "brew", ["cleanup", "--prune=all", "-s"], "~/Library/Caches/Homebrew",
                              env="HOMEBREW_CACHE", note="old versions and downloads")


@dataclass
class CacheStatus:
    cache: DevCache
    path: str
    bytes: int
    tool_path: str | None

    @property
    def clearable(self) -> bool:
        return not self.cache.report_only and self.tool_path is not None and self.bytes > 0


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


SIZE_TTL_S = 3600  # status, rescue and watch reuse a cache's measured size for this long
_SIZES_FILE = "cache_sizes.json"


def _load_sizes() -> dict:
    try:
        with open(state_dir() / _SIZES_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_sizes(sizes: dict) -> None:
    from yuma.fsio import atomic_write_text, state_lock

    try:
        with state_lock("cache_sizes"):
            atomic_write_text(state_dir() / _SIZES_FILE, json.dumps(sizes))
    except OSError:
        pass


def invalidate_size(path: str) -> None:
    """Drop a single cache path from cache_sizes.json after clearing it."""
    sizes = _load_sizes()
    if path in sizes:
        sizes.pop(path, None)
        _save_sizes(sizes)


def _size(path: str, sizes: dict | None, max_age_s: float, now: float) -> int:
    """Bytes under path. With sizes (the cache), an answer younger than max_age_s is reused
    unless the folder's own modified time moved (something added or removed at its top)."""
    try:
        mtime = os.stat(path).st_mtime
    except OSError:
        mtime = 0.0
    if sizes is not None:
        hit = sizes.get(path)
        if isinstance(hit, list) and len(hit) == 3 and hit[2] == mtime and 0 <= now - hit[1] <= max_age_s:
            return int(hit[0])
    size = tree_stats(path, deduplicate_hardlinks=True)[0]
    if sizes is not None:
        sizes[path] = [size, now, mtime]
    return size


def _measure_cache(c: DevCache, sizes: dict | None = None, max_age_s: float = 0.0,
                   now: float = 0.0) -> CacheStatus | None:
    path = c.cache_dir()
    if c.report_only:
        if not os.path.isdir(path):
            return None
        return CacheStatus(c, path, _size(path, sizes, max_age_s, now), None)
    tool = shutil.which(c.tool)
    exists = os.path.isdir(path)
    if not (exists or tool):
        return None
    size = _size(path, sizes, max_age_s, now) if exists else 0
    return CacheStatus(c, path, size, tool)


def survey(caches: list[DevCache], max_age_s: float = 0.0) -> list[CacheStatus]:
    """Caches whose folder exists or whose tool is installed, measured in parallel.
    max_age_s: reuse a size measured that recently (status, rescue and watch pass SIZE_TTL_S: the uv
    cache alone is a 12 GB walk); 0, the default, always measures (`yuma caches`, before clearing)."""
    if not caches:
        return []
    sizes = _load_sizes() if max_age_s > 0 else None
    now = time.time()

    def one(c: DevCache) -> CacheStatus | None:
        return _measure_cache(c, sizes, max_age_s, now)

    if len(caches) == 1:
        res = one(caches[0])
        out = [res] if res is not None else []
    else:
        with ThreadPoolExecutor(max_workers=min(len(caches), io_threads(6))) as pool:
            out = [r for r in pool.map(one, caches) if r is not None]
    if sizes is not None:
        _save_sizes({k: v for k, v in sizes.items() if isinstance(v, list) and len(v) == 3
                     and 0 <= now - v[1] <= max(max_age_s, SIZE_TTL_S)})
    return out


def clear(status: CacheStatus, *, pre_bytes: int | None = None) -> ClearResult:
    c = status.cache
    if os.path.normcase(status.tool_path or "") != os.path.normcase(sys.executable):
        check_sandbox(status.tool_path)  # tests: never a real package manager (fakes run as python)
    check_sandbox(status.path)
    # Reuse fresh `pre_bytes` when caller just walked it; otherwise measure afresh right before clearing.
    before = pre_bytes if pre_bytes is not None else (
        tree_stats(status.path, deduplicate_hardlinks=True)[0] if os.path.isdir(status.path) else 0
    )
    kw = {"creationflags": _NO_WINDOW} if IS_WINDOWS else {}
    try:
        # Stream stdout/stderr keeping only the tail line so multi-GB cache clears don't buffer MBs in RAM.
        proc = subprocess.Popen(
            [status.tool_path, *c.clear_args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", stdin=subprocess.DEVNULL, **kw,
        )
        last_line = ""
        deadline = time.monotonic() + CLEAR_TIMEOUT_S
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                s = line.strip()
                if s:
                    last_line = s[:400]
                if time.monotonic() > deadline:
                    proc.kill()
                    raise subprocess.TimeoutExpired([status.tool_path, *c.clear_args], CLEAR_TIMEOUT_S)
            rem = max(0.1, deadline - time.monotonic())
            proc.wait(timeout=rem)
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass
        ok = proc.returncode == 0
        detail = last_line if ok else f"exit {proc.returncode}: {last_line}"
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            pass
        ok, detail = False, f"timed out after {CLEAR_TIMEOUT_S}s"
    except OSError as e:
        ok, detail = False, str(e)
    after = tree_stats(status.path, deduplicate_hardlinks=True)[0] if os.path.isdir(status.path) else 0
    invalidate_size(status.path)
    return ClearResult(c.name, before, after, ok, detail)
