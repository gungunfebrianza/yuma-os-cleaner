"""Free space over time, for a sparkline and a "full in N days" line without `yuma watch`.

`watch` snapshots record free space on the temp drive every tick. People who never install it
still run `status`, `clean` and friends now and then, so those record one point per volume too
(at most every SAMPLE_EVERY_S, the last KEEP_DAYS days) in the meta table. Both are merged.
"""
import json
import time

from yuma.forecast import Forecast, forecast_disk
from yuma.snapshot import Snapshot

SAMPLE_EVERY_S = 1800.0
KEEP_DAYS = 14
MAX_POINTS = 1000
BLOCKS = "▁▂▃▄▅▆▇█"
ASCII_BLOCKS = "_.-~=*#@"


def _key(volume: str) -> str:
    return f"free_history:{volume}"


def record(store, volume: str, free: int, total: int, now: float | None = None) -> bool:
    """Add one (ts, free, total) point for volume unless the last one is recent. True when added."""
    now = now if now is not None else time.time()
    try:
        pts = json.loads(store.meta_get(_key(volume)) or "[]")
    except (ValueError, TypeError):
        pts = []
    if not isinstance(pts, list):
        pts = []
    if pts and isinstance(pts[-1], list) and now - pts[-1][0] < SAMPLE_EVERY_S:
        return False
    pts.append([round(now), int(free), int(total)])
    cutoff = now - KEEP_DAYS * 86400
    pts = [p for p in pts if isinstance(p, list) and len(p) == 3 and p[0] >= cutoff][-MAX_POINTS:]
    store.meta_set(_key(volume), json.dumps(pts, separators=(",", ":")))
    return True


def history(store, volume: str, *, days: float = 7.0, temp_volume: str | None = None,
            now: float | None = None) -> list[tuple[float, int, int]]:
    """(ts, free, total) points for volume, oldest first: its own samples plus, for the temp
    volume, watch snapshots."""
    now = now if now is not None else time.time()
    since = now - days * 86400
    try:
        pts = [tuple(p) for p in json.loads(store.meta_get(_key(volume)) or "[]")
               if isinstance(p, list) and len(p) == 3 and p[0] >= since]
    except (ValueError, TypeError):
        pts = []
    if temp_volume is not None and volume == temp_volume:
        pts += [(s.ts, s.free_bytes, s.disk_bytes) for s in store.snapshots(since=since, totals_only=True)
                if s.disk_bytes]
    return sorted(pts)


def forecast(points: list[tuple[float, int, int]]) -> Forecast | None:
    return forecast_disk([Snapshot(ts=t, full=False, free_bytes=f, disk_bytes=d) for t, f, d in points])


def spark(values: list[float], width: int = 12, *, ascii_only: bool = False) -> str:
    """values resampled to width buckets (mean of each), drawn low to high. Empty when flat or too few."""
    if len(values) < 2:
        return ""
    if len(values) > width:
        step = len(values) / width
        values = [sum(b) / len(b) for b in (values[int(i * step):max(int((i + 1) * step), int(i * step) + 1)]
                                            for i in range(width))]
    lo, hi = min(values), max(values)
    chars = ASCII_BLOCKS if ascii_only else BLOCKS
    if hi - lo < 1:
        return chars[len(chars) // 2] * len(values)
    return "".join(chars[min(len(chars) - 1, int((v - lo) / (hi - lo) * (len(chars) - 1) + 0.5))] for v in values)


def can_draw_blocks(console) -> bool:
    enc = (getattr(console, "encoding", "") or "").lower().replace("-", "")
    return enc.startswith("utf")


def summary(points: list[tuple[float, int, int]], *, ascii_only: bool = False) -> tuple[str, Forecast | None]:
    """"▇▆▆▅▃▂ 7d, -2.1 GB/day, full in ~9 days" for the points, and the forecast behind it."""
    from yuma.receipt import hb

    if len(points) < 2:
        return "", None
    line = spark([p[1] for p in points], ascii_only=ascii_only)
    span_d = (points[-1][0] - points[0][0]) / 86400
    span = f"{span_d:.0f}d" if span_d >= 1 else f"{span_d * 24:.0f}h"
    fc = forecast(points)
    tail = ""
    if fc is not None:
        tail = f", {'+' if fc.bytes_per_day >= 0 else '-'}{hb(abs(fc.bytes_per_day))}/day"
        if fc.days_to_full is not None:
            tail += f", full in ~{fc.days_to_full:.0f} days" if fc.days_to_full >= 1 else ", full within a day"
    return (f"{line} {span}{tail}" if line else tail.lstrip(", ")), fc
