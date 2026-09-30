"""JSONL audit trail — one line per file actually deleted."""
import json
import os
from datetime import datetime
from pathlib import Path


class AuditLogger:
    def __init__(self, log_dir: Path | None = None):
        self.log_dir = log_dir or Path(os.environ.get("LOCALAPPDATA", ".")) / "yuma" / "logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.log_dir / "audit.jsonl"

    def log_delete(self, target: str, path: str, size: int) -> None:
        entry = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "target": target,
            "path": path,
            "size": size,
        }
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def read_since(self, days: int) -> list[dict]:
        if not self.path.exists():
            return []
        cutoff = datetime.now().timestamp() - days * 86400
        entries = []
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if datetime.fromisoformat(entry["ts"]).timestamp() >= cutoff:
                        entries.append(entry)
                except (json.JSONDecodeError, KeyError, ValueError):
                    continue
        return entries
