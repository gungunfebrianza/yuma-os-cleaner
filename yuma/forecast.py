"""Disk-full forecast and "is a clean worth it yet" gate."""
from dataclasses import dataclass

from yuma.snapshot import Snapshot

MIN_SPAN_S = 3600  # need at least an hour of history for a slope
MIN_POINTS = 3


@dataclass
class Forecast:
    free_bytes: int
    bytes_per_day: float  # negative = shrinking free space
    days_to_full: float | None  # None when free space is stable or growing


def _slope(points: list[tuple[float, float]]) -> float:
    """Least-squares slope, y per second."""
    n = len(points)
    mx = sum(x for x, _ in points) / n
    my = sum(y for _, y in points) / n
    den = sum((x - mx) ** 2 for x, _ in points)
    return 0.0 if den == 0 else sum((x - mx) * (y - my) for x, y in points) / den


def forecast_disk(snaps: list[Snapshot]) -> Forecast | None:
    pts = [(s.ts, float(s.free_bytes)) for s in snaps if s.disk_bytes]
    if len(pts) < MIN_POINTS or pts[-1][0] - pts[0][0] < MIN_SPAN_S:
        return None
    per_s = _slope(pts)
    free = int(pts[-1][1])
    days = None if per_s >= 0 else free / -per_s / 86400
    return Forecast(free_bytes=free, bytes_per_day=per_s * 86400, days_to_full=days)


def temp_growth_per_day(snaps: list[Snapshot]) -> float | None:
    """Bytes per day of temp growth from full snapshots (cleaning shows up as shrinkage)."""
    pts = [(s.ts, float(s.total_bytes)) for s in snaps if s.full]
    if len(pts) < MIN_POINTS or pts[-1][0] - pts[0][0] < MIN_SPAN_S:
        return None
    return _slope(pts) * 86400


def clean_worth_it(reclaimable_bytes: int, min_gain_mb: float) -> bool:
    return reclaimable_bytes >= min_gain_mb * 1024**2
