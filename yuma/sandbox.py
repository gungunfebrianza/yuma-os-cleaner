"""Prevention: run a command with TEMP/TMP pointed at a private folder that has a size quota.

A leaking tool then fills its own folder, not %TEMP%. The folder is evicted oldest-first while
the command runs, and removed when it exits (children killed first, since they hold locks).
Crashed runs leave a marker with the owner pid; `sweep_stale` removes those.
"""
import json
import os
import re
import shutil
import stat as statmod
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from yuma.cleaner import check_sandbox, is_reparse_point
from yuma.fsio import atomic_write_text
from yuma.paths import state_dir

MARKER = ".yuma-owner"
_SAFE_APP_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sandbox_base() -> Path:
    return state_dir() / "sandbox"


def _sanitize_app(app: str) -> str:
    clean = _SAFE_APP_RE.sub("_", app or "").strip("._-")
    return (clean or "app")[:48]


def _scan_files(root: Path) -> tuple[list[tuple[float, int, str]], int]:
    out = []
    total = 0
    stack = [str(root)]
    while stack:
        try:
            it = os.scandir(stack.pop())
        except OSError:
            continue
        with it:
            for e in it:
                if e.name == MARKER:
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if is_reparse_point(st):
                    continue
                if statmod.S_ISDIR(st.st_mode):
                    stack.append(e.path)
                elif statmod.S_ISREG(st.st_mode):
                    out.append((st.st_mtime, st.st_size, e.path))
                    total += st.st_size
    return out, total


def _files_by_age(root: Path):
    files, _total = _scan_files(root)
    return sorted(files)


def dir_size(root: Path) -> int:
    _files, total = _scan_files(root)
    return total


def enforce_quota(root: Path, quota_bytes: int) -> int:
    """Delete oldest files until the folder fits the quota. Returns bytes removed."""
    check_sandbox(str(root))
    files, total = _scan_files(root)
    if total <= quota_bytes:
        return 0
    files.sort()
    root_real = os.path.normcase(os.path.realpath(str(root)))
    removed = 0
    for _m, size, path in files:
        if total <= quota_bytes:
            break
        try:
            parent_real = os.path.normcase(os.path.realpath(os.path.dirname(path)))
            if not (parent_real == root_real or parent_real.startswith(root_real + os.sep)):
                continue  # a child subdir was swapped for a link outside the sandbox
            st = os.lstat(path)
            if is_reparse_point(st) or not statmod.S_ISREG(st.st_mode):
                continue
            if os.name == "nt" and not (st.st_mode & statmod.S_IWRITE):
                os.chmod(path, statmod.S_IWRITE)  # Windows only: chmod follows links on POSIX
            os.remove(path)
        except OSError:
            continue  # locked: leave it, try the next
        total -= size
        removed += size
    return removed


def rmtree_retry(path: Path, seconds: float = 5.0) -> bool:
    def _on_err(func, p, _exc):
        if os.name != "nt":
            return  # POSIX: a read-only bit never blocks removal, and chmod would follow a link
        try:
            if not is_reparse_point(os.lstat(p)):
                os.chmod(p, statmod.S_IWRITE)
                func(p)
        except OSError:
            pass

    deadline = time.time() + seconds
    delay = 0.1
    while True:
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_on_err)
            else:
                shutil.rmtree(path, onerror=_on_err)
        except OSError:
            pass
        if not path.exists():
            return True
        if time.time() >= deadline:
            return False
        time.sleep(delay)
        delay = min(delay * 2, 1.0)


def _kill_tree(pid: int) -> None:
    import psutil

    try:
        parent = psutil.Process(pid)
    except psutil.Error:
        return
    kids = parent.children(recursive=True)
    for p in kids + [parent]:
        try:
            p.kill()
        except psutil.Error:
            pass
    psutil.wait_procs(kids + [parent], timeout=3)


def run_sandboxed(cmd: list[str], app: str, quota_bytes: int, base: Path | None = None,
                  poll_s: float = 5.0) -> int:
    import psutil

    base = base or sandbox_base()
    base.mkdir(parents=True, exist_ok=True)
    safe_app = _sanitize_app(app)
    run_dir = base / f"{safe_app}-{os.getpid()}-{int(time.time())}-{uuid.uuid4().hex[:6]}"
    run_dir.mkdir()
    me = psutil.Process()
    atomic_write_text(run_dir / MARKER, json.dumps({"pid": me.pid, "create_time": me.create_time()}))
    env = dict(os.environ, TEMP=str(run_dir), TMP=str(run_dir), TMPDIR=str(run_dir))
    stop = threading.Event()

    def watcher():
        while not stop.wait(poll_s):
            try:
                enforce_quota(run_dir, quota_bytes)
            except OSError:
                pass

    proc = None
    t = threading.Thread(target=watcher, daemon=True)
    try:
        proc = subprocess.Popen(cmd, env=env)
        t.start()
        try:
            code = proc.wait()
        except KeyboardInterrupt:
            code = 130
    finally:
        stop.set()
        if proc is not None:
            _kill_tree(proc.pid)
        if t.is_alive():
            t.join(timeout=5.0)
        rmtree_retry(run_dir)
    return code


def sweep_stale(base: Path | None = None) -> list[str]:
    """Remove sandbox folders whose owner process is gone. Returns the removed folder names."""
    import psutil

    base = base or sandbox_base()
    removed = []
    if not base.exists():
        return removed
    for d in base.iterdir():
        marker = d / MARKER
        if not d.is_dir() or not marker.exists():
            continue  # not ours
        try:
            info = json.loads(marker.read_text())
            alive = abs(psutil.Process(info["pid"]).create_time() - info["create_time"]) < 1.0
        except (psutil.Error, ValueError, KeyError, OSError):
            alive = False
        if not alive and rmtree_retry(d, 3.0):
            removed.append(d.name)
    return removed
