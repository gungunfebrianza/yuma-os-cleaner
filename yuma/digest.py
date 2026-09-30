"""Weekly digest: what was freed, what leaked, who the top offenders are, what got fixed or regressed."""
import html
import time
from dataclasses import dataclass, field
from datetime import datetime

from yuma.forecast import Forecast, forecast_disk
from yuma.snapshot import Snapshot
from yuma.store import Store

MB = 1024**2
GB = 1024**3
TREND_MIN_INFLOW = 10  # entries per half-window below which a family is "quiet"


@dataclass
class Offender:
    family: str
    inflow_entries: int
    inflow_bytes: int
    now_entries: int
    now_bytes: int
    trend: str = ""  # fixed | regressed | ongoing | ""


@dataclass
class Digest:
    days: int
    snapshots: int
    freed_bytes: int
    reaped_groups: int
    alerts: int
    offenders: list[Offender] = field(default_factory=list)
    forecast: Forecast | None = None
    totals: list[tuple[float, int]] = field(default_factory=list)  # (ts, temp bytes), full snapshots


def _inflow(snaps: list[Snapshot], fam: str, attr: str) -> int:
    """Sum of positive steps: growth counted, cleaning (negative steps) ignored."""
    total, last = 0, None
    for s in snaps:
        v = getattr(s.families[fam], attr) if fam in s.families else 0
        if last is not None and v > last:
            total += v - last
        last = v
    return total


def build_digest(store: Store, days: int = 7, now: float | None = None) -> Digest:
    now = now if now is not None else time.time()
    snaps = store.snapshots(since=now - days * 86400)
    full = [s for s in snaps if s.full]
    events = store.events(since=now - days * 86400, limit=100000)
    d = Digest(days=days, snapshots=len(snaps), freed_bytes=0, reaped_groups=0,
               alerts=sum(1 for e in events if e["kind"] == "alert"))
    for e in events:
        if e["kind"] == "action" and not e["dry_run"] and e["data"]:
            d.freed_bytes += e["data"].get("bytes", 0)
        elif e["kind"] == "reap":
            d.reaped_groups += 1
    d.totals = [(s.ts, s.total_bytes) for s in full]
    d.forecast = forecast_disk(snaps)
    if not snaps:
        return d

    mid = now - days * 86400 / 2
    first = [s for s in snaps if s.ts < mid]
    second = [s for s in snaps if s.ts >= mid]
    families = {f for s in snaps for f in s.families}
    last = snaps[-1]
    for fam in families:
        ib = _inflow(full, fam, "bytes")
        ie = _inflow(snaps, fam, "entries")
        if ie == 0 and ib == 0:
            continue
        a, b = _inflow(first, fam, "entries"), _inflow(second, fam, "entries")
        trend = ""
        if a >= TREND_MIN_INFLOW and b < 0.1 * a:
            trend = "fixed"
        elif a < 0.25 * b and b >= TREND_MIN_INFLOW:
            trend = "regressed"
        elif a >= TREND_MIN_INFLOW and b >= TREND_MIN_INFLOW:
            trend = "ongoing"
        cur = last.families.get(fam)
        d.offenders.append(Offender(fam, ie, ib, cur.entries if cur else 0, cur.bytes if cur else 0, trend))
    d.offenders.sort(key=lambda o: (o.inflow_bytes, o.inflow_entries), reverse=True)
    return d


def _hb(n: float) -> str:
    return f"{n / GB:.2f} GB" if abs(n) >= GB else f"{n / MB:.0f} MB"


def render_text(d: Digest, top: int = 10) -> str:
    lines = [f"yuma digest, last {d.days} days ({d.snapshots} snapshots)",
             f"  freed by automatic actions: {_hb(d.freed_bytes)}",
             f"  orphan process groups reaped: {d.reaped_groups}",
             f"  alerts raised: {d.alerts}"]
    if d.forecast:
        f = d.forecast
        eta = f"full in {f.days_to_full:.0f} days" if f.days_to_full is not None else "stable"
        lines.append(f"  free space {_hb(f.free_bytes)}, trend {_hb(f.bytes_per_day)}/day: {eta}")
    if d.offenders:
        lines += ["", "top offenders (growth inflow, cleaning not subtracted):"]
        for o in d.offenders[:top]:
            tag = f"  [{o.trend.upper()}]" if o.trend else ""
            lines.append(f"  {o.family:<44} +{o.inflow_entries:>5} entries  +{_hb(o.inflow_bytes):>9}  "
                         f"now {o.now_entries} / {_hb(o.now_bytes)}{tag}")
    fixed = [o.family for o in d.offenders if o.trend == "fixed"]
    regressed = [o.family for o in d.offenders if o.trend == "regressed"]
    if fixed:
        lines.append("\nfixed (leak stopped): " + ", ".join(fixed))
    if regressed:
        lines.append("regressed (leak started or restarted): " + ", ".join(regressed))
    return "\n".join(lines)


def _spark(points: list[tuple[float, int]], w: int = 420, h: int = 60) -> str:
    if len(points) < 2:
        return "<p>not enough full snapshots for a chart yet</p>"
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    lo, hi = min(ys), max(ys)
    span_x, span_y = (xs[-1] - xs[0]) or 1, (hi - lo) or 1
    pts = " ".join(f"{(x - xs[0]) / span_x * w:.1f},{h - (y - lo) / span_y * (h - 4) - 2:.1f}" for x, y in points)
    return (f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="temp size over time">'
            f'<polyline fill="none" stroke="#2563eb" stroke-width="2" points="{pts}"/></svg>')


def render_html(d: Digest, top: int = 15) -> str:
    rows = "".join(
        f"<tr><td>{html.escape(o.family)}</td><td>{o.inflow_entries}</td><td>{_hb(o.inflow_bytes)}</td>"
        f"<td>{o.now_entries}</td><td>{_hb(o.now_bytes)}</td><td>{html.escape(o.trend)}</td></tr>"
        for o in d.offenders[:top])
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!doctype html><meta charset="utf-8"><title>yuma digest</title>
<style>body{{font:14px system-ui;margin:2rem auto;max-width:860px;padding:0 1rem}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #8884;padding:.35rem .5rem;text-align:left}}
h1{{font-size:1.3rem}}</style>
<h1>yuma digest, last {d.days} days <small>({stamp})</small></h1>
<p>Freed by automatic actions: <b>{_hb(d.freed_bytes)}</b> &middot; orphan groups reaped: <b>{d.reaped_groups}</b>
&middot; alerts: <b>{d.alerts}</b></p>
<h2>Temp size</h2>{_spark(d.totals)}
<h2>Top offenders</h2>
<table><tr><th>Family</th><th>New entries</th><th>Growth</th><th>Entries now</th><th>Size now</th><th>Trend</th></tr>{rows}</table>
"""
