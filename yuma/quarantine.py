"""Quarantine: move files to a holding folder instead of deleting, so a clean can be undone.

Layout: <base>/<run_id>/files/<n>  plus <base>/<run_id>/manifest.jsonl mapping back to the
original path. Runs older than the retention window are purged.
"""
import json
import os
import shutil
import stat as statmod
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def default_base() -> Path:
    from yuma.paths import app_dir

    return app_dir() / "quarantine"


def _is_link(st: os.stat_result) -> bool:
    if statmod.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def _validate_run_id(run_id: str) -> None:
    if not run_id or "/" in run_id or "\\" in run_id or run_id in (".", "..") or ".." in run_id:
        raise ValueError(f"Invalid quarantine run id: {run_id!r}")


class Quarantine:
    def __init__(self, base: Path | None = None, run_id: str | None = None):
        self.base = base or default_base()
        if run_id is not None:
            _validate_run_id(run_id)
            self.run_id = run_id
        else:
            self.run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        self.run_dir = self.base / self.run_id
        self.files_dir = self.run_dir / "files"
        self.manifest = self.run_dir / "manifest.jsonl"
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self._n = 0
        self._lock = threading.Lock()
        self._fh = None
        self._open_depth = 0

    def open(self) -> "Quarantine":
        """Keep the manifest file open across a batch of stashes to avoid per-file open/close."""
        with self._lock:
            self._open_depth += 1
            if self._fh is None:
                self._fh = open(self.manifest, "a", encoding="utf-8")
        return self

    def close(self) -> None:
        with self._lock:
            if self._open_depth > 0:
                self._open_depth -= 1
            if self._open_depth == 0 and self._fh is not None:
                try:
                    self._fh.flush()
                finally:
                    self._fh.close()
                    self._fh = None

    def __enter__(self) -> "Quarantine":
        return self.open()

    def __exit__(self, *_exc) -> None:
        self.close()

    def _write_manifest(self, record: dict) -> None:
        line = json.dumps(record) + "\n"
        with self._lock:
            if self._fh is not None:
                self._fh.write(line)
                self._fh.flush()
            else:
                with open(self.manifest, "a", encoding="utf-8") as f:
                    f.write(line)

    def stash(self, target: str, path: str, size: int) -> None:
        """Thread-safe. Manifest line goes first: a crash mid-move can never lose the way back
        (restore skips entries whose stored file is missing)."""
        st = os.lstat(path)
        if _is_link(st):
            raise PermissionError(f"refusing to quarantine symlink/reparse point: {path}")
        if not (st.st_mode & statmod.S_IWRITE):
            os.chmod(path, statmod.S_IWRITE)
        with self._lock:
            self._n += 1
            n = self._n
        stored = self.files_dir / str(n)
        entry = {"target": target, "path": path, "stored": str(stored), "size": size}
        self._write_manifest(entry)
        try:
            shutil.move(path, stored)
        except BaseException:
            # Record that this move never completed so quarantine_health does not count it as restored.
            try:
                self._write_manifest({"failed": str(stored)})
            except OSError:
                pass
            raise


def list_runs(base: Path | None = None) -> list[Path]:
    base = base or default_base()
    if not base.exists():
        return []
    return sorted(p for p in base.iterdir() if p.is_dir())


def _dir_size(p: Path) -> int:
    total = 0
    stack = [str(p)]
    while stack:
        try:
            it = os.scandir(stack.pop())
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if _is_link(st):
                    continue
                if statmod.S_ISDIR(st.st_mode):
                    stack.append(e.path)
                elif statmod.S_ISREG(st.st_mode):
                    total += st.st_size
    return total


def _read_manifest(manifest: Path) -> list[dict]:
    """Return active manifest entries, filtering out entries marked as failed mid-move."""
    if not manifest.exists():
        return []
    raw: list[dict] = []
    failed: set[str] = set()
    with open(manifest, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "failed" in entry:
                failed.add(str(entry["failed"]))
            elif "stored" in entry and "path" in entry:
                raw.append(entry)
    return [e for e in raw if str(e["stored"]) not in failed]


def run_summary(run_dir: Path) -> dict:
    entries = _read_manifest(run_dir / "manifest.jsonl")
    return {"run": run_dir.name, "files": len(entries), "bytes": _dir_size(run_dir)}


def _rmtree_safe(path: Path) -> None:
    def _on_err(func, p, _exc):
        try:
            if not _is_link(os.lstat(p)):
                os.chmod(p, statmod.S_IWRITE)
                func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_on_err)
    else:
        shutil.rmtree(path, onerror=_on_err)


def purge(older_than_days: int, base: Path | None = None) -> tuple[int, int]:
    """Delete quarantine runs whose folder is older than N days. Returns (runs, bytes)."""
    cutoff = time.time() - older_than_days * 86400
    runs = freed = 0
    for run_dir in list_runs(base):
        try:
            if run_dir.stat().st_mtime > cutoff:
                continue
        except OSError:
            continue
        before = _dir_size(run_dir)
        try:
            _rmtree_safe(run_dir)
        except OSError:
            pass
        after = _dir_size(run_dir) if run_dir.exists() else 0
        freed += max(0, before - after)
        if not run_dir.exists():
            runs += 1
    return runs, freed


def restore(run_id: str, base: Path | None = None) -> tuple[int, list[str]]:
    """Move files of a run back to their original paths. Never overwrites an existing file."""
    _validate_run_id(run_id)
    base_dir = (base or default_base()).resolve()
    run_dir = (base_dir / run_id).resolve()
    try:
        run_dir.relative_to(base_dir)
    except ValueError as e:
        raise ValueError(f"Invalid quarantine run id: {run_id!r}") from e
    manifest = run_dir / "manifest.jsonl"
    if not manifest.exists():
        raise FileNotFoundError(f"No quarantine run '{run_id}'")

    files_root = (run_dir / "files").resolve()
    restored, problems = 0, []
    for entry in _read_manifest(manifest):
        stored, dest = Path(entry["stored"]), Path(entry["path"])
        try:
            stored.resolve().relative_to(files_root)
        except ValueError:
            problems.append(f"unsafe stored path, skipped: {stored}")
            continue
        if not stored.exists():
            continue  # already restored
        if os.path.lexists(dest):
            problems.append(f"exists, skipped: {dest}")
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(dest):
                problems.append(f"exists, skipped: {dest}")
                continue
            shutil.move(str(stored), str(dest))
            restored += 1
        except OSError as e:
            problems.append(f"{dest}: {e}")
    return restored, problems


def _run_created(run_dir: Path) -> float:
    try:
        return datetime.strptime(run_dir.name[:15], "%Y%m%d-%H%M%S").timestamp()
    except ValueError:
        return run_dir.stat().st_mtime


def quarantine_health(keep_days: int, base: Path | None = None, now: float | None = None) -> dict:
    """Size held, oldest run, days until auto-purge, and how often quarantine was used to undo.

    A file counts as restored when its manifest line exists but the stored copy is gone while the
    run folder is still there (purge removes whole runs, so it never looks like a restore)."""
    now = now if now is not None else time.time()
    runs = []
    for run_dir in list_runs(base):
        entries = _read_manifest(run_dir / "manifest.jsonl")
        total = len(entries)
        restored = sum(1 for e in entries if not Path(e["stored"]).exists())
        runs.append({"run": run_dir.name, "created": _run_created(run_dir), "files": total,
                     "restored": restored, "bytes": _dir_size(run_dir),
                     "days_left": keep_days - (now - run_dir.stat().st_mtime) / 86400})
    used = sum(1 for r in runs if r["restored"])
    return {
        "runs": runs,
        "bytes": sum(r["bytes"] for r in runs),
        "oldest": min((r["created"] for r in runs), default=None),
        "next_purge_days": min((r["days_left"] for r in runs), default=None),
        "runs_with_restore": used,
        "restore_rate": (used / len(runs)) if runs else None,
    }
