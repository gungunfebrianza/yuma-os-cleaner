"""Space budgets: "this folder may use 5 GB". `yuma watch` alerts when one goes over and says what grew.

budgets.json in yuma's state folder holds, per folder, its limit and the last measurement: total
and the biggest sub-folders. The alert compares the two, so it names the part that grew:

    ~/Library/Caches/com.foo is 6.2 GB, over its 5 GB budget; grew most: Cache.db-wal +1.1 GB
"""
import os
import time
from dataclasses import dataclass, field

from yuma.receipt import hb

FILE = "budgets.json"
TOP_PARTS = 8
UNITS = {"": 1, "b": 1, "k": 1024, "kb": 1024, "m": 1024**2, "mb": 1024**2, "g": 1024**3, "gb": 1024**3,
         "t": 1024**4, "tb": 1024**4}


def parse_bytes(text: str) -> int:
    """"5G", "500mb", "1.5 TB", "2048" (bytes) -> bytes."""
    import re

    m = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z]*)\s*", text or "")
    if not m or m.group(2).lower() not in UNITS:
        raise ValueError(f"not a size: {text!r} (use e.g. 500M, 5G, 1.5T)")
    return int(float(m.group(1)) * UNITS[m.group(2).lower()])


@dataclass
class Budget:
    path: str
    limit: int
    last_bytes: int | None = None
    last_ts: float | None = None
    parts: dict[str, int] = field(default_factory=dict)


@dataclass
class Check:
    budget: Budget
    bytes: int
    over: bool
    grew: list[tuple[str, int]]  # (part, bytes grown since the last check), biggest first

    def message(self) -> str:
        msg = f"{self.budget.path} is {hb(self.bytes)}, " + (
            f"over its {hb(self.budget.limit)} budget" if self.over else f"within its {hb(self.budget.limit)} budget")
        if self.grew:
            msg += "; grew most: " + ", ".join(f"{p} +{hb(b)}" for p, b in self.grew[:3])
        return msg


def _path() -> str:
    from yuma.paths import state_dir

    return str(state_dir() / FILE)


def load() -> list[Budget]:
    from yuma.fsio import load_json_state

    data = load_json_state(_path(), default={"budgets": []})
    out = []
    for b in (data or {}).get("budgets", []):
        if isinstance(b, dict) and isinstance(b.get("path"), str) and isinstance(b.get("limit"), int):
            out.append(Budget(b["path"], b["limit"], b.get("last_bytes"), b.get("last_ts"),
                              {k: int(v) for k, v in (b.get("parts") or {}).items()}))
    return out


def save(budgets: list[Budget]) -> None:
    from yuma.fsio import save_json_state

    save_json_state(_path(), {"budgets": [b.__dict__ for b in budgets]})


def add(path: str, limit: int) -> Budget:
    path = os.path.abspath(os.path.expanduser(path))
    budgets = [b for b in load() if b.path != path]
    b = Budget(path, limit)
    budgets.append(b)
    save(budgets)
    return b


def remove(path: str) -> bool:
    path = os.path.abspath(os.path.expanduser(path))
    budgets = load()
    kept = [b for b in budgets if b.path != path]
    save(kept)
    return len(kept) != len(budgets)


def measure(path: str) -> tuple[int, dict[str, int]]:
    from yuma.live import folder_stats

    if os.path.isfile(path):
        return os.path.getsize(path), {}
    fs = folder_stats(path, depth=1, keep_newest=1, track_parts=True)
    top = dict(sorted(fs.parts.items(), key=lambda kv: -kv[1])[:TOP_PARTS * 4])
    return fs.bytes, top


def check(budgets: list[Budget] | None = None, *, now: float | None = None, record: bool = True) -> list[Check]:
    """Measure every budgeted folder, compare with its limit and with the last measurement."""
    now = now if now is not None else time.time()
    budgets = load() if budgets is None else budgets
    out = []
    for b in budgets:
        if not os.path.exists(b.path):
            continue
        total, parts = measure(b.path)
        grew = sorted(((k, v - b.parts.get(k, 0)) for k, v in parts.items() if v - b.parts.get(k, 0) > 0),
                      key=lambda kv: -kv[1]) if b.last_bytes is not None else []
        out.append(Check(b, total, total > b.limit, grew))
        if record:
            b.last_bytes, b.last_ts = total, now
            b.parts = dict(sorted(parts.items(), key=lambda kv: -kv[1])[:TOP_PARTS * 4])
    if record and budgets:
        save(budgets)
    return out
