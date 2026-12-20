"""Audit trail of what yuma removed.

audit.jsonl holds one summary line per target per run: files, bytes and the biggest top-level
folders. The per-file list of a run goes to logs/runs/<run>.jsonl.gz, kept DETAIL_KEEP_DAYS.
An older audit.jsonl written one line per file is compacted on first use: its lines become daily
summaries and the original is archived gzipped next to the run details.
"""
import atexit
import gzip
import json
import os
import shutil
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

DETAIL_KEEP_DAYS = 30
MAX_SUMMARY_BYTES = 20 * 1024**2  # audit.jsonl above this rotates to audit.jsonl.1
TOP_FOLDERS = 5
MAX_TRACKED_FOLDERS = 2000


def _top_folder(path: str) -> str:
    """The file's folder cut to 8 levels, e.g. C:\\Users\\u\\AppData\\Local\\Temp\\r42full\\x: enough to say where."""
    return os.sep.join(os.path.dirname(path).split(os.sep)[:8])


class AuditLogger:
    def __init__(self, log_dir: Path | None = None):
        if log_dir is None:
            from yuma.paths import app_dir

            log_dir = app_dir() / "logs"
        self.log_dir = log_dir
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.log_dir / "audit.jsonl"
        self.runs_dir = self.log_dir / "runs"
        self.run_id = datetime.now().strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        self._pending: dict[str, dict] = {}  # target -> {"files", "size", "folders": {folder: bytes}}
        self._detail = None
        self._registered = False
        self._lock = threading.RLock()
        _compact_legacy(self.path, self.runs_dir)

    def __enter__(self) -> "AuditLogger":
        return self

    def __exit__(self, *_exc) -> None:
        self.flush()

    def log_delete(self, target: str, path: str, size: int, *, quarantined: bool = False) -> None:
        with self._lock:
            agg = self._pending.setdefault(target, {"files": 0, "size": 0, "q_files": 0, "q_size": 0, "folders": {}})
            if quarantined:
                agg["q_files"] += 1
                agg["q_size"] += size
            else:
                agg["files"] += 1
                agg["size"] += size
            folder = _top_folder(path)
            folders = agg["folders"]
            folders[folder] = folders.get(folder, 0) + size
            if len(folders) > MAX_TRACKED_FOLDERS:
                # Bound memory on huge runs while retaining the heaviest folders accurately.
                kept = sorted(folders.items(), key=lambda kv: -kv[1])[: MAX_TRACKED_FOLDERS // 4]
                agg["folders"] = dict(kept)
            if self._detail is None:
                self.runs_dir.mkdir(parents=True, exist_ok=True)
                self._detail = gzip.open(self.runs_dir / f"{self.run_id}.jsonl.gz", "at", encoding="utf-8")
            rec = {"target": target, "path": path, "size": size}
            if quarantined:
                rec["quarantined"] = True
            self._detail.write(json.dumps(rec) + "\n")
            if not self._registered:
                atexit.register(self._flush_at_exit)  # a caller that forgets flush() still gets its summary
                self._registered = True

    def log_event(self, target: str, files: int, size: int, *, action: str = "delete") -> None:
        """Record a non-file summary event (e.g. quarantine purge freeing bytes, or restore reversing)."""
        ts = datetime.now().isoformat(timespec="seconds")
        rec = {"ts": ts, "target": target, "files": int(files), "size": int(size),
               "run": self.run_id, "action": action, "top": []}
        with self._lock:
            from yuma.fsio import ProcessLock
            lock = ProcessLock(self.log_dir / "audit.lock")
            lock.acquire()
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec) + "\n")
                self._rotate()
            finally:
                lock.release()

    def flush(self) -> None:
        """Write one summary line per target and close the detail file. Safe to call repeatedly."""
        with self._lock:
            if self._detail is not None:
                try:
                    self._detail.close()
                finally:
                    self._detail = None
            if self._registered:
                atexit.unregister(self._flush_at_exit)
                self._registered = False
            if not self._pending:
                return
            ts = datetime.now().isoformat(timespec="seconds")
            from yuma.fsio import ProcessLock
            lock = ProcessLock(self.log_dir / "audit.lock")
            lock.acquire()
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    for target, agg in self._pending.items():
                        top = sorted(agg["folders"].items(), key=lambda kv: -kv[1])[:TOP_FOLDERS]
                        top_list = [[p, b] for p, b in top]
                        if agg["files"]:
                            f.write(json.dumps({"ts": ts, "target": target, "files": agg["files"], "size": agg["size"],
                                                "run": self.run_id, "action": "delete", "top": top_list}) + "\n")
                        if agg["q_files"]:
                            f.write(json.dumps({"ts": ts, "target": target, "files": agg["q_files"],
                                                "size": agg["q_size"], "run": self.run_id, "quarantined": True,
                                                "action": "quarantine", "top": top_list}) + "\n")
                self._pending.clear()
                self._rotate()
            finally:
                lock.release()

    def _flush_at_exit(self) -> None:
        try:
            self.flush()
        except OSError:
            pass

    def _rotate(self) -> None:
        try:
            if self.path.stat().st_size > MAX_SUMMARY_BYTES:
                os.replace(self.path, self.path.with_name("audit.jsonl.1"))
        except OSError:
            pass
        cutoff = time.time() - DETAIL_KEEP_DAYS * 86400
        if self.runs_dir.exists():
            for p in self.runs_dir.glob("*.gz"):
                try:
                    if p.stat().st_mtime < cutoff:
                        p.unlink()
                except OSError:
                    pass

    def read_since(self, days: int) -> list[dict]:
        """Summary entries newer than `days`. Each has target, files and size (files is 1 for
        lines written before summaries existed)."""
        cutoff = datetime.now().timestamp() - days * 86400
        entries = []
        for path in (self.path.with_name("audit.jsonl.1"), self.path):
            if not path.exists():
                continue
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                        if datetime.fromisoformat(entry["ts"]).timestamp() >= cutoff:
                            entry.setdefault("files", 1)
                            entries.append(entry)
                    except (json.JSONDecodeError, KeyError, ValueError):
                        continue
        return entries


def _compact_legacy(path: Path, runs_dir: Path) -> None:
    """Turn a per-file audit.jsonl into daily summaries. Runs once: a summary file has no line
    without a "files" key, which is checked on the first line only."""
    try:
        if path.stat().st_size < 1024**2:
            return
        with open(path, "r", encoding="utf-8") as f:
            first = json.loads(f.readline() or "{}")
    except (OSError, ValueError):
        return
    if "files" in first:
        return
    days: dict[tuple[str, str], dict] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                e = json.loads(line)
                key = (e["ts"][:10], e["target"])
            except (ValueError, KeyError, TypeError):
                continue
            agg = days.setdefault(key, {"files": 0, "size": 0, "last": e["ts"]})
            agg["files"] += e.get("files", 1)
            agg["size"] += e.get("size", 0)
            agg["last"] = max(agg["last"], e["ts"])
    runs_dir.mkdir(parents=True, exist_ok=True)
    archive = runs_dir / f"legacy-{datetime.now():%Y%m%d-%H%M%S}.jsonl.gz"
    with open(path, "rb") as src, gzip.open(archive, "wb") as dst:
        shutil.copyfileobj(src, dst)
    from yuma.fsio import atomic_write_text

    lines = [
        json.dumps({"ts": agg["last"], "target": target, "files": agg["files"], "size": agg["size"],
                    "run": "legacy", "top": []})
        for (_day, target), agg in sorted(days.items())
    ]
    atomic_write_text(path, ("\n".join(lines) + "\n") if lines else "")
