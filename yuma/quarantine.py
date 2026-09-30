"""Quarantine: move files to a holding folder instead of deleting, so a clean can be undone.

Layout: <base>/<run_id>/files/<n>  plus <base>/<run_id>/manifest.jsonl mapping back to the
original path. Runs older than the retention window are purged.
"""
import json
import os
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path


def default_base() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", ".")) / "yuma" / "quarantine"


class Quarantine:
    def __init__(self, base: Path | None = None, run_id: str | None = None):
        self.base = base or default_base()
        self.run_id = run_id or datetime.now().strftime("%Y%m%d-%H%M%S")
        self.run_dir = self.base / self.run_id
        self.files_dir = self.run_dir / "files"
        self.manifest = self.run_dir / "manifest.jsonl"
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self._n = 0
        self._lock = threading.Lock()

    def stash(self, target: str, path: str, size: int) -> None:
        """Thread-safe. Manifest line goes first: a crash mid-move can never lose the way back
        (restore skips entries whose stored file is missing)."""
        with self._lock:
            self._n += 1
            n = self._n
        stored = self.files_dir / str(n)
        entry = {"target": target, "path": path, "stored": str(stored), "size": size}
        with self._lock:
            with open(self.manifest, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
        shutil.move(path, stored)


def list_runs(base: Path | None = None) -> list[Path]:
    base = base or default_base()
    if not base.exists():
        return []
    return sorted(p for p in base.iterdir() if p.is_dir())


def _dir_size(p: Path) -> int:
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file())


def run_summary(run_dir: Path) -> dict:
    manifest = run_dir / "manifest.jsonl"
    count = 0
    if manifest.exists():
        with open(manifest, "r", encoding="utf-8") as f:
            count = sum(1 for line in f if line.strip())
    return {"run": run_dir.name, "files": count, "bytes": _dir_size(run_dir)}


def purge(older_than_days: int, base: Path | None = None) -> tuple[int, int]:
    """Delete quarantine runs whose folder is older than N days. Returns (runs, bytes)."""
    cutoff = time.time() - older_than_days * 86400
    runs = freed = 0
    for run_dir in list_runs(base):
        if run_dir.stat().st_mtime > cutoff:
            continue
        freed += _dir_size(run_dir)
        shutil.rmtree(run_dir, ignore_errors=True)
        runs += 1
    return runs, freed


def restore(run_id: str, base: Path | None = None) -> tuple[int, list[str]]:
    """Move files of a run back to their original paths. Never overwrites an existing file."""
    run_dir = (base or default_base()) / run_id
    manifest = run_dir / "manifest.jsonl"
    if not manifest.exists():
        raise FileNotFoundError(f"No quarantine run '{run_id}'")

    restored, problems = 0, []
    with open(manifest, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            entry = json.loads(line)
            stored, dest = Path(entry["stored"]), Path(entry["path"])
            if not stored.exists():
                continue  # already restored
            if dest.exists():
                problems.append(f"exists, skipped: {dest}")
                continue
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(stored, dest)
                restored += 1
            except OSError as e:
                problems.append(f"{dest}: {e}")
    return restored, problems
