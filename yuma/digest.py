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


def build_digest(store: Store, days: int = 7, now: float | None = None, *,
                 snaps: list[Snapshot] | None = None) -> Digest:
    now = now if now is not None else time.time()
    since = now - days * 86400
    if snaps is None:
        snaps = store.snapshots(since=since)
    else:
        snaps = [s for s in snaps if s.ts >= since]
    full = [s for s in snaps if s.full]
    events = store.events(since=since, limit=100000)
    d = Digest(days=days, snapshots=len(snaps), freed_bytes=0, reaped_groups=0,
               alerts=sum(1 for e in events if e["kind"] == "alert"))
    for e in events:
        if e["dry_run"] or not e["data"]:
            if e["kind"] == "reap" and not e["dry_run"]:
                d.reaped_groups += 1
            continue
        if e["kind"] in ("action", "cache_clear", "hibernate"):
            d.freed_bytes += int(e["data"].get("bytes", 0) or 0)
        elif e["kind"] == "rescue":
            freed_map = e["data"].get("freed")
            if isinstance(freed_map, dict):
                d.freed_bytes += sum(int(v or 0) for v in freed_map.values())
            else:
                d.freed_bytes += int(e["data"].get("bytes", 0) or 0)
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
    step = max(1, len(points) // 160)
    sampled = points[::step]
    if sampled[-1] != points[-1]:
        sampled.append(points[-1])
    xs = [p[0] for p in sampled]
    ys = [p[1] for p in sampled]
    lo, hi = min(ys), max(ys)
    span_x, span_y = (xs[-1] - xs[0]) or 1, (hi - lo) or 1
    pts = " ".join(f"{(x - xs[0]) / span_x * w:.1f},{h - (y - lo) / span_y * (h - 4) - 2:.1f}" for x, y in sampled)
    return (f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="temp size over time">'
            f'<polyline fill="none" stroke="#2563eb" stroke-width="2" points="{pts}"/></svg>')


def render_html(d: Digest, top: int = 15) -> str:
    rows = "".join(
        f'<tr><td>{html.escape(o.family)}</td><td class="num">{o.inflow_entries:,}</td>'
        f'<td class="num">{_hb(o.inflow_bytes)}</td><td class="num">{o.now_entries:,}</td>'
        f'<td class="num">{_hb(o.now_bytes)}</td>'
        f'<td><span class="tag {html.escape(o.trend)}">{html.escape(o.trend)}</span></td></tr>'
        for o in d.offenders[:top])
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>yuma digest</title>
<style>
:root{{--bg:#fafaf8;--fg:#1c1c1a;--mut:#6b6b66;--line:#0002;--card:#fff;--ok:#15803d;--bad:#b91c1c;--warn:#b45309;--acc:#2563eb}}
@media (prefers-color-scheme:dark){{:root{{--bg:#151514;--fg:#e8e8e4;--mut:#9a9a93;--line:#fff3;--card:#1e1e1c;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;--acc:#60a5fa}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,sans-serif}}
main{{max-width:860px;margin:0 auto;padding:1.5rem 16px 3rem}}
section{{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:1rem;margin:1rem 0}}
h1{{font-size:1.35rem;margin:0 0 .3rem}}h2{{font-size:1rem;margin:0 0 .6rem}}.muted{{color:var(--mut)}}
.tbl-wrap{{overflow-x:auto;-webkit-overflow-scrolling:touch}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid var(--line);padding:.35rem .5rem;text-align:left}}
.num{{text-align:right;font-variant-numeric:tabular-nums}}
.tag.fixed{{color:var(--ok)}}.tag.regressed{{color:var(--bad)}}.tag.ongoing{{color:var(--warn)}}
svg{{width:100%;height:auto;display:block}}
@media print{{body{{background:#fff;color:#000}}section{{break-inside:avoid;border-color:#ccc}}}}
</style></head><body><main>
<h1>yuma digest, last {d.days} days <small class="muted">({stamp})</small></h1>
<p>Freed by automatic actions: <b>{_hb(d.freed_bytes)}</b> &middot; orphan groups reaped: <b>{d.reaped_groups}</b>
&middot; alerts: <b>{d.alerts}</b></p>
<section><h2>Temp size</h2>{_spark(d.totals)}</section>
<section><h2>Top offenders</h2>
<div class="tbl-wrap"><table><tr><th>Family</th><th class="num">New entries</th><th class="num">Growth</th><th class="num">Entries now</th><th class="num">Size now</th><th>Trend</th></tr>{rows}</table></div></section>
</main></body></html>
"""
