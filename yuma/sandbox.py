"""Prevention: run a command with TEMP/TMP pointed at a private folder that has a size quota.

A leaking tool then fills its own folder, not %TEMP%. The folder is evicted oldest-first while
the command runs, and removed when it exits (children killed first, since they hold locks).
Crashed runs leave a marker with the owner pid; `sweep_stale` removes those.
"""
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

from yuma.cleaner import is_reparse_point
from yuma.paths import state_dir

MARKER = ".yuma-owner"


def sandbox_base() -> Path:
    return state_dir() / "sandbox"


def _files_by_age(root: Path):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        # never follow links
        dirnames[:] = [d for d in dirnames if not is_reparse_point(os.lstat(os.path.join(dirpath, d)))]
        for f in filenames:
            p = os.path.join(dirpath, f)
            if f == MARKER:
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not is_reparse_point(st):
                out.append((st.st_mtime, st.st_size, p))
    return sorted(out)


def dir_size(root: Path) -> int:
    return sum(s for _m, s, _p in _files_by_age(root))


def enforce_quota(root: Path, quota_bytes: int) -> int:
    """Delete oldest files until the folder fits the quota. Returns bytes removed."""
    files = _files_by_age(root)
    total = sum(s for _m, s, _p in files)
    removed = 0
    for _m, size, path in files:
        if total <= quota_bytes:
            break
        try:
            os.chmod(path, 0o600)
            os.remove(path)
        except OSError:
            continue  # locked: leave it, try the next
        total -= size
        removed += size
    return removed


def rmtree_retry(path: Path, seconds: float = 5.0) -> bool:
    deadline = time.time() + seconds
    delay = 0.1
    while True:
        shutil.rmtree(path, ignore_errors=True)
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
    run_dir = base / f"{app}-{os.getpid()}-{int(time.time())}"
    run_dir.mkdir()
    me = psutil.Process()
    (run_dir / MARKER).write_text(json.dumps({"pid": me.pid, "create_time": me.create_time()}))
    env = dict(os.environ, TEMP=str(run_dir), TMP=str(run_dir), TMPDIR=str(run_dir))
    stop = threading.Event()

    def watcher():
        while not stop.wait(poll_s):
            enforce_quota(run_dir, quota_bytes)

    proc = subprocess.Popen(cmd, env=env)
    t = threading.Thread(target=watcher, daemon=True)
    t.start()
    try:
        code = proc.wait()
    except KeyboardInterrupt:
        code = 130
    finally:
        stop.set()
        _kill_tree(proc.pid)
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
