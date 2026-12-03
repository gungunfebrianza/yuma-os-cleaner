"""Disk-full forecast and "is a clean worth it yet" gate."""
import statistics
from dataclasses import dataclass

from yuma.snapshot import Snapshot

MIN_SPAN_S = 3600  # need at least an hour of history for a slope
MIN_POINTS = 3
THEIL_SEN_MAX_PTS = 120


@dataclass
class Forecast:
    free_bytes: int
    bytes_per_day: float  # negative = shrinking free space
    days_to_full: float | None  # None when free space is stable or growing
    confidence: float | None = None  # R^2-like fit quality in [0, 1]


def _ols_slope(points: list[tuple[float, float]]) -> tuple[float, float]:
    """Centered least-squares slope (y per second) and R^2 fit quality."""
    n = len(points)
    x0 = points[0][0]
    xs = [x - x0 for x, _ in points]
    ys = [y for _, y in points]
    mx = sum(xs) / n
    my = sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return 0.0, 0.0
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den
    ss_tot = sum((y - my) ** 2 for y in ys)
    if ss_tot == 0:
        return slope, 1.0
    intercept = my - slope * mx
    ss_res = sum((y - (intercept + slope * x)) ** 2 for x, y in zip(xs, ys))
    r2 = max(0.0, min(1.0, 1.0 - ss_res / ss_tot))
    return slope, r2


def _slope(points: list[tuple[float, float]]) -> float:
    """Robust trend slope (y per second): Theil-Sen median pairwise slope when 5+ points exist
    (resistant to one-off downloads or clean runs), centered OLS for smaller series."""
    n = len(points)
    if n < 5:
        return _ols_slope(points)[0]
    pts = points
    if n > THEIL_SEN_MAX_PTS:
        step = n / THEIL_SEN_MAX_PTS
        pts = [points[int(i * step)] for i in range(THEIL_SEN_MAX_PTS)]
        if pts[-1] != points[-1]:
            pts[-1] = points[-1]
    slopes: list[float] = []
    m = len(pts)
    for i in range(m):
        xi, yi = pts[i]
        for j in range(i + 1, m):
            dx = pts[j][0] - xi
            if dx > 0:
                slopes.append((pts[j][1] - yi) / dx)
    return statistics.median(slopes) if slopes else 0.0


def forecast_disk(snaps: list[Snapshot]) -> Forecast | None:
    pts = [(s.ts, float(s.free_bytes)) for s in snaps if s.disk_bytes]
    if len(pts) < MIN_POINTS or pts[-1][0] - pts[0][0] < MIN_SPAN_S:
        return None
    per_s = _slope(pts)
    _ols, r2 = _ols_slope(pts)
    free = int(pts[-1][1])
    days = None if per_s >= 0 else free / -per_s / 86400
    return Forecast(free_bytes=free, bytes_per_day=per_s * 86400, days_to_full=days, confidence=round(r2, 2))


def temp_growth_per_day(snaps: list[Snapshot]) -> float | None:
    """Bytes per day of temp growth from full snapshots (cleaning shows up as shrinkage)."""
    pts = [(s.ts, float(s.total_bytes)) for s in snaps if s.full]
    if len(pts) < MIN_POINTS or pts[-1][0] - pts[0][0] < MIN_SPAN_S:
        return None
    return _slope(pts) * 86400


def clean_worth_it(reclaimable_bytes: int, min_gain_mb: float) -> bool:
    return reclaimable_bytes >= min_gain_mb * 1024**2
