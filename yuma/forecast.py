"""Disk-full forecast and "is a clean worth it yet" gate."""
import statistics
from dataclasses import dataclass

from yuma.snapshot import Snapshot

MIN_SPAN_S = 3600  # need at least an hour of history for a slope
MIN_POINTS = 3
THEIL_SEN_MAX_PTS = 120
MAX_DAYS_TO_FULL = 3650.0  # > 10 years is effectively stable (avoid absurd noise projections)


@dataclass
class Forecast:
    free_bytes: int
    bytes_per_day: float  # negative = shrinking free space
    days_to_full: float | None  # None when free space is stable or growing
    confidence: float | None = None  # robust fit quality in [0, 1]


def _subsample_by_time(points: list[tuple[float, float]], limit: int) -> list[tuple[float, float]]:
    """Bucket evenly across the time span (not by list index) so high-density recent ticks don't
    drown out thinned older history."""
    if len(points) <= limit:
        return points
    t0, t1 = points[0][0], points[-1][0]
    span = t1 - t0
    if span <= 0:
        return points[-limit:]
    buckets: dict[int, list[tuple[float, float]]] = {}
    for x, y in points:
        idx = min(limit - 1, int((x - t0) / span * limit))
        buckets.setdefault(idx, []).append((x, y))
    out = [
        (statistics.median(p[0] for p in b), statistics.median(p[1] for p in b))
        for _, b in sorted(buckets.items())
    ]
    if out[-1] != points[-1]:
        out[-1] = points[-1]
    return out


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


def _robust_fit_score(points: list[tuple[float, float]], slope: float) -> float:
    """Robust R^2-like fit score matching a Theil-Sen slope (1 - median(|res|) / median(|y - med|))."""
    x0 = points[0][0]
    xs = [x - x0 for x, _ in points]
    ys = [y for _, y in points]
    intercept = statistics.median(y - slope * x for x, y in zip(xs, ys))
    med_y = statistics.median(ys)
    mad_tot = statistics.median(abs(y - med_y) for y in ys)
    if mad_tot == 0:
        return 1.0
    mad_res = statistics.median(abs(y - (intercept + slope * x)) for x, y in zip(xs, ys))
    return max(0.0, min(1.0, 1.0 - (mad_res / mad_tot) ** 2))


def _slope(points: list[tuple[float, float]]) -> float:
    """Robust trend slope (y per second): Theil-Sen median pairwise slope when 5+ points exist
    (resistant to one-off downloads or clean runs), centered OLS for smaller series."""
    n = len(points)
    if n < 5:
        return _ols_slope(points)[0]
    pts = _subsample_by_time(points, THEIL_SEN_MAX_PTS)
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
    if len(pts) < 5:
        per_s, conf = _ols_slope(pts)
    else:
        per_s = _slope(pts)
        conf = _robust_fit_score(_subsample_by_time(pts, THEIL_SEN_MAX_PTS), per_s)
    free = int(pts[-1][1])
    if per_s >= 0:
        days = None
    else:
        raw_days = free / -per_s / 86400
        days = None if raw_days > MAX_DAYS_TO_FULL else raw_days
    return Forecast(free_bytes=free, bytes_per_day=per_s * 86400, days_to_full=days, confidence=round(conf, 2))


def temp_growth_per_day(snaps: list[Snapshot]) -> float | None:
    """Gross positive inflow (bytes/day) of temp from full snapshots, ignoring cleaning drops."""
    full = [s for s in snaps if s.full]
    if len(full) < MIN_POINTS or full[-1].ts - full[0].ts < MIN_SPAN_S:
        return None
    inflow = sum(max(0, b.total_bytes - a.total_bytes) for a, b in zip(full, full[1:]))
    span = full[-1].ts - full[0].ts
    return inflow / span * 86400


def what_if_forecast(snaps: list[Snapshot], fc: Forecast | None = None, top_n: int = 3) -> list[dict]:
    """Simulate runway if the top growing temp families were auto-quarantined/capped."""
    fc = fc or forecast_disk(snaps)
    if fc is None or fc.days_to_full is None or fc.bytes_per_day >= 0:
        return []
    full = [s for s in snaps if s.full and s.families]
    if len(full) < 2 or full[-1].ts - full[0].ts < MIN_SPAN_S:
        return []
    span_days = (full[-1].ts - full[0].ts) / 86400
    fams: dict[str, int] = {}
    for a, b in zip(full, full[1:]):
        for name, cur in b.families.items():
            if name == "(total)":
                continue
            prev_b = a.families[name].bytes if name in a.families else 0
            if cur.bytes > prev_b:
                fams[name] = fams.get(name, 0) + (cur.bytes - prev_b)
    ranked = sorted(((b / span_days, name) for name, b in fams.items() if b > 0), reverse=True)[:top_n]
    scenarios = []
    cum_saved = 0.0
    names_acc: list[str] = []
    for rate, name in ranked:
        cum_saved += rate
        names_acc.append(name)
        new_rate = fc.bytes_per_day + cum_saved  # bytes_per_day is negative
        if new_rate >= 0:
            new_days = None
        else:
            d = fc.free_bytes / -new_rate
            new_days = None if d > MAX_DAYS_TO_FULL else round(d, 1)
        scenarios.append({
            "families": list(names_acc),
            "saved_bytes_per_day": int(cum_saved),
            "projected_days_to_full": new_days,
        })
    return scenarios


def clean_worth_it(reclaimable_bytes: int, min_gain_mb: float) -> bool:
    return reclaimable_bytes >= min_gain_mb * 1024**2
