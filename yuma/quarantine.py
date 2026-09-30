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


def _run_created(run_dir: Path) -> float:
    try:
        return datetime.strptime(run_dir.name, "%Y%m%d-%H%M%S").timestamp()
    except ValueError:
        return run_dir.stat().st_mtime


def quarantine_health(keep_days: int, base: Path | None = None, now: float | None = None) -> dict:
    """Size held, oldest run, days until auto-purge, and how often quarantine was used to undo.

    A file counts as restored when its manifest line exists but the stored copy is gone while the
    run folder is still there (purge removes whole runs, so it never looks like a restore)."""
    now = now if now is not None else time.time()
    runs = []
    for run_dir in list_runs(base):
        total = restored = 0
        manifest = run_dir / "manifest.jsonl"
        if manifest.exists():
            with open(manifest, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    total += 1
                    if not Path(entry["stored"]).exists():
                        restored += 1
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
