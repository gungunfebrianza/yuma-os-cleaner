"""`yuma report`: everything the history knows, as one self-contained HTML file (no server, no network).

collect_report() gathers the data, render_report() draws it. Charts are inline SVG; the treemap is
a small inline script that drills from the temp root into families, entries and sub-folders.
"""
import html
import json
import time
from dataclasses import dataclass, field
from datetime import datetime

from yuma.analyze import Analysis
from yuma.digest import Digest, build_digest
from yuma.forecast import Forecast, forecast_disk
from yuma.health import Health, compute_health
from yuma.owners import owners_map
from yuma.policy import Policy
from yuma.quarantine import quarantine_health
from yuma.snapshot import Snapshot
from yuma.store import Store

DAY = 86400
MB = 1024**2
GB = 1024**3
TOP_SERIES = 6
OWNER_LOOKUPS = 15


@dataclass
class DayPoint:
    day: str
    leaked: int = 0
    freed: int = 0
    new_entries: int = 0


@dataclass
class ReportData:
    days: int
    generated: float
    health: Health
    digest: Digest
    forecast: Forecast | None
    snaps: list[Snapshot]
    per_day: list[DayPoint] = field(default_factory=list)
    series: dict[str, list[tuple[float, int]]] = field(default_factory=dict)  # family -> (ts, bytes)
    new_per_day: dict[str, dict[str, int]] = field(default_factory=dict)  # family -> day -> new entries
    runs: list[dict] = field(default_factory=list)
    locked: list[dict] = field(default_factory=list)  # {path, size, reason, owners, target, ts}
    orphans: list[dict] = field(default_factory=list)  # {name, procs, age_h, entry}
    quarantine: dict = field(default_factory=dict)
    restore_events: int = 0
    analysis: Analysis | None = None
    min_age_days: float = 7.0
    keep_days: int = 14
    memory: dict = field(default_factory=dict)  # memory_summary()


def memory_summary(store: Store, since: float, top: int = 6) -> dict:
    """RAM by hour of day (local time) and the apps behind it, from the hourly sums `yuma serve` keeps."""
    sysrows, apps = store.mem_hourly(since)
    if not sysrows:
        return {}
    by_hod: list[list[float]] = [[] for _ in range(24)]
    for r in sysrows:
        by_hod[time.localtime(r["hour"]).tm_hour].append(r["avg"])
    hod = [sum(v) / len(v) if v else None for v in by_hod]
    hours = len(sysrows)
    per: dict[str, dict] = {}
    for a in apps:
        d = per.setdefault(a["name"], {"sum": 0.0, "peak": 0, "hod": [[] for _ in range(24)]})
        d["sum"] += a["avg"]
        d["peak"] = max(d["peak"], a["peak"])
        d["hod"][time.localtime(a["hour"]).tm_hour].append(a["avg"])
    rows = []
    for name, d in per.items():
        avg = d["sum"] / hours  # hours where the app was not among the biggest count as zero
        h24 = [sum(v) / len(v) if v else None for v in d["hod"]]
        seen = [(x, h) for h, x in enumerate(h24) if x is not None]
        peak_avg, busiest = max(seen) if seen else (0.0, 0)
        rows.append({"name": name, "avg": avg, "peak": d["peak"], "busiest": busiest, "busiest_avg": peak_avg})
    rows.sort(key=lambda r: -r["avg"])
    rows = rows[:top]
    insights = [f"{r['name']} averages {hb(r['avg'])} and peaks around {r['busiest']:02d}:00 ({hb(r['busiest_avg'])})"
                for r in rows[:4]]
    known = [(x, h) for h, x in enumerate(hod) if x is not None]
    if len(known) >= 6:
        worst, best = max(known), min(known)
        insights.insert(0, f"RAM is fullest around {worst[1]:02d}:00 ({worst[0]:.0f}% on average) and emptiest around "
                           f"{best[1]:02d}:00 ({best[0]:.0f}%)")
    return {"hod": hod, "hours": hours, "peak_pct": max(r["peak"] for r in sysrows), "apps": rows,
            "insights": insights}


def _day(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


def per_day_flow(snaps: list[Snapshot], runs: list[dict]) -> list[DayPoint]:
    """Leaked bytes (positive steps between full snapshots) and new entries (positive steps between
    any snapshots) against bytes freed by real cleans, per calendar day."""
    days: dict[str, DayPoint] = {}

    def at(ts: float) -> DayPoint:
        d = _day(ts)
        return days.setdefault(d, DayPoint(d))

    full = [s for s in snaps if s.full]
    for a, b in zip(full, full[1:]):
        at(b.ts).leaked += max(0, b.total_bytes - a.total_bytes)
    for a, b in zip(snaps, snaps[1:]):
        at(b.ts).new_entries += max(0, b.total_entries - a.total_entries)
    for r in runs:
        if not r["dry_run"]:
            at(r["ts"]).freed += r["bytes_freed"] or 0
    return [days[d] for d in sorted(days)]


def family_series(snaps: list[Snapshot], top: int = TOP_SERIES) -> dict[str, list[tuple[float, int]]]:
    """Size over time for the families that grew the most, from full snapshots."""
    full = [s for s in snaps if s.full]
    inflow: dict[str, int] = {}
    for a, b in zip(full, full[1:]):
        for fam, st in b.families.items():
            inflow[fam] = inflow.get(fam, 0) + max(0, st.bytes - (a.families[fam].bytes if fam in a.families else 0))
    names = sorted(inflow, key=lambda f: -inflow[f])[:top]
    if not names and full:
        names = [f.family for f in sorted(full[-1].families.values(), key=lambda f: -f.bytes)[:top]]
    return {n: [(s.ts, s.families[n].bytes if n in s.families else 0) for s in full] for n in names}


def new_entries_per_day(snaps: list[Snapshot], top: int = 5) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for a, b in zip(snaps, snaps[1:]):
        for fam, st in b.families.items():
            d = st.entries - (a.families[fam].entries if fam in a.families else 0)
            if d > 0:
                day = out.setdefault(fam, {})
                day[_day(b.ts)] = day.get(_day(b.ts), 0) + d
    ranked = sorted(out, key=lambda f: -sum(out[f].values()))[:top]
    return {f: out[f] for f in ranked}


def collect_report(store: Store, policy: Policy, *, days: int = 30, analysis: Analysis | None = None,
                   orphans: list | None = None, min_age_days: float = 7.0, quarantine_base=None,
                   lookup_owners: bool = True, now: float | None = None,
                   startup_cost: dict | None = None, memory_view: dict | None = None) -> ReportData:
    now = now if now is not None else time.time()
    since = now - days * DAY
    snaps = store.snapshots(since=since)
    runs = store.runs(since=since, include_dry=True)
    real_runs = [r for r in runs if not r["dry_run"]]
    orphans = orphans or []
    mem_hist = memory_summary(store, since)
    if memory_view is None and mem_hist.get("hod"):
        vals = [v for v in mem_hist["hod"] if v is not None]
        if vals:
            memory_view = {"percent": sum(vals) / len(vals), "commit_total": 0, "commit_limit": 0,
                           "leaks": [], "spikes": []}
    data = ReportData(
        days=days, generated=now,
        health=compute_health(policy, snaps, len(orphans), real_runs, now, startup=startup_cost, memory=memory_view),
        digest=build_digest(store, days, now, snaps=snaps), forecast=forecast_disk(snaps), snaps=snaps,
        per_day=per_day_flow(snaps, runs), series=family_series(snaps),
        new_per_day=new_entries_per_day(snaps), runs=real_runs, analysis=analysis,
        min_age_days=min_age_days, keep_days=policy.keep_days,
        quarantine=quarantine_health(policy.keep_days, quarantine_base, now),
        restore_events=len(store.events(since=since, kind="restore")), memory=mem_hist)
    data.orphans = [{"name": o.name, "procs": [f"{p.name} ({p.pid})" for p in o.procs[:6]],
                     "count": len(o.procs), "age_h": o.age_s / 3600, "entry": o.entry_path} for o in orphans]

    seen: set[str] = set()
    candidates: list[tuple[dict, dict]] = []
    for r in reversed(real_runs):  # newest run first, each path once
        for item in r["locked_top"]:
            if item["path"] in seen or len(candidates) >= OWNER_LOOKUPS:
                continue
            seen.add(item["path"])
            candidates.append((item, r))
    # Batch owner lookups in ONE system query instead of N+1 /proc scans or lsof spawns!
    om = owners_map([it["path"] for it, _r in candidates]) if (lookup_owners and candidates) else {}
    for item, r in candidates:
        owners = om.get(item["path"], [])
        data.locked.append({**item, "owners": [f"{n} ({p})" for p, n in owners], "target": r["target"],
                            "ts": r["ts"]})
    return data


# ---------- formatting ----------

def _e(x) -> str:
    return html.escape(str(x))


def hb(n: float) -> str:
    n = float(n or 0)
    if abs(n) >= GB:
        return f"{n / GB:.2f} GB"
    if abs(n) >= MB:
        return f"{n / MB:.0f} MB"
    return f"{n / 1024:.0f} KB" if abs(n) >= 1024 else f"{n:.0f} B"


def _ts(t: float) -> str:
    return datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M")


# ---------- svg charts ----------

def _line_chart(series: dict[str, list[tuple[float, int]]], w: int = 760, h: int = 240, fmt=None) -> str:
    fmt = fmt or hb
    pts = [p for s in series.values() for p in s]
    if len(pts) < 2 or all(len(s) < 2 for s in series.values()):
        return '<p class="muted">Needs at least two full snapshots. Run <code>yuma watch</code> for a day.</p>'
    x0, x1 = min(p[0] for p in pts), max(p[0] for p in pts)
    y1 = max(p[1] for p in pts) or 1
    L, R, T, B = 62, 12, 10, 26
    sx = lambda x: L + (x - x0) / ((x1 - x0) or 1) * (w - L - R)
    sy = lambda y: T + (1 - y / y1) * (h - T - B)
    g = []
    for i in range(5):
        v = y1 * i / 4
        g.append(f'<line class="grid" x1="{L}" x2="{w - R}" y1="{sy(v):.1f}" y2="{sy(v):.1f}"/>'
                 f'<text class="axis" x="{L - 6}" y="{sy(v) + 4:.1f}" text-anchor="end">{_e(fmt(v))}</text>')
    for i in range(4):
        x = x0 + (x1 - x0) * i / 3
        g.append(f'<text class="axis" x="{sx(x):.1f}" y="{h - 6}" text-anchor="middle">'
                 f'{datetime.fromtimestamp(x):%m-%d %H:%M}</text>')
    lines, legend, dots = [], [], []
    for i, (fam, s) in enumerate(series.items()):
        # Downsample polylines to <= 160 points so 30-day reports don't emit bloated SVG DOM strings
        step_line = max(1, len(s) // 160)
        sampled = s[::step_line]
        if sampled and sampled[-1] != s[-1]:
            sampled.append(s[-1])
        d = " ".join(f"{sx(x):.1f},{sy(y):.1f}" for x, y in sampled)
        lines.append(f'<polyline class="s{i % 8}" fill="none" stroke-width="2" points="{d}"/>')
        step_pt = max(1, len(s) // 40)
        for x, y in s[::step_pt]:
            tip = f"{fam} ({datetime.fromtimestamp(x):%m-%d %H:%M}): {fmt(y)}"
            dots.append(f'<circle class="pt s{i % 8}" cx="{sx(x):.1f}" cy="{sy(y):.1f}" r="4">'
                        f'<title>{_e(tip)}</title></circle>')
        legend.append(f'<span><i class="sw s{i % 8}"></i>{_e(fam)}</span>')
    return (f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="size per family over time">{"".join(g)}'
            f'{"".join(lines)}{"".join(dots)}</svg><div class="legend">{"".join(legend)}</div>')


def _bars(rows: list[tuple[str, float, str]], w: int = 760) -> str:
    """Horizontal bars: (label, value, value text)."""
    if not rows:
        return '<p class="muted">Nothing to show.</p>'
    top = max(v for _l, v, _t in rows) or 1
    lab = 250
    out = []
    for i, (label, v, text) in enumerate(rows):
        y = i * 26
        bw = max(1.0, (w - lab - 210) * v / top) if v else 0
        out.append(f'<g><title>{_e(label)}: {_e(text)}</title>'
                   f'<text class="axis" x="{lab - 8}" y="{y + 16}" text-anchor="end">{_e(label[:38])}</text>'
                   f'<rect class="bar" x="{lab}" y="{y + 3}" width="{bw:.1f}" height="17" rx="2"/>'
                   f'<text class="axis" x="{lab + bw + 6:.1f}" y="{y + 16}">{_e(text)}</text></g>')
    return f'<svg viewBox="0 0 {w} {len(rows) * 26}" role="img">{"".join(out)}</svg>'


def _flow_chart(points: list[DayPoint], w: int = 760, h: int = 220) -> str:
    if not points:
        return '<p class="muted">No history yet.</p>'
    top = max(max(p.leaked, p.freed) for p in points) or 1
    L, B, T = 62, 26, 10
    slot = (w - L - 10) / len(points)
    bw = min(22.0, slot / 2.4)
    out = []
    for i in range(5):
        v = top * i / 4
        y = T + (1 - v / top) * (h - T - B)
        out.append(f'<line class="grid" x1="{L}" x2="{w - 10}" y1="{y:.1f}" y2="{y:.1f}"/>'
                   f'<text class="axis" x="{L - 6}" y="{y + 4:.1f}" text-anchor="end">{_e(hb(v))}</text>')
    step = max(1, len(points) // 8)
    for i, p in enumerate(points):
        cx = L + slot * (i + 0.5)
        for j, (val, cls) in enumerate(((p.leaked, "leak"), (p.freed, "freed"))):
            bh = (h - T - B) * val / top
            out.append(f'<rect class="{cls}" x="{cx - bw + j * bw:.1f}" y="{h - B - bh:.1f}" width="{bw:.1f}" '
                       f'height="{bh:.1f}"><title>{_e(p.day)} {cls}: {_e(hb(val))}</title></rect>')
        if i % step == 0:
            out.append(f'<text class="axis" x="{cx:.1f}" y="{h - 8}" text-anchor="middle">{_e(p.day[5:])}</text>')
    return (f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="leaked versus freed per day">{"".join(out)}</svg>'
            f'<div class="legend"><span><i class="sw leak"></i>leaked (new temp data)</span>'
            f'<span><i class="sw freed"></i>freed by cleaning</span></div>')


def _throughput_chart(runs: list[dict], w: int = 760, h: int = 140) -> str:
    pts = [(r["ts"], (r["scanned"] or 0) / r["duration_s"]) for r in runs if r["duration_s"] and r["scanned"]]
    if len(pts) < 2:
        return '<p class="muted">Needs two or more clean runs.</p>'
    return _line_chart({"files scanned per second": [(t, int(v)) for t, v in pts]}, w, h,
                       fmt=lambda v: f"{v:,.0f}")


# ---------- sections ----------

def _health_section(d: ReportData) -> str:
    h = d.health
    rows = "".join(
        f'<tr><td>{_e(p.name)}</td><td>{_e(p.detail)}</td>'
        f'<td class="num">-{p.penalty:.0f} / {p.max_penalty}</td></tr>' for p in h.parts)
    eta = ""
    if d.forecast:
        f = d.forecast
        eta = (f"free {hb(f.free_bytes)}, trend {hb(f.bytes_per_day)}/day, "
               + (f"full in about {f.days_to_full:.0f} days" if f.days_to_full is not None else "stable"))
    return (f'<div class="score {h.grade}"><b>{h.score}</b><span>{h.grade}</span></div>'
            + _tbl(f'<tr><th>Part</th><th>Now</th><th class="num">Penalty</th></tr>{rows}')
            + (f'<p class="muted">Disk forecast: {_e(eta)}</p>' if eta else
               '<p class="muted">Disk forecast needs 3+ snapshots over an hour.</p>'))


def _memory_section(d: ReportData) -> str:
    m = d.memory
    if not m:
        return '<p class="muted">No RAM history yet. Run <code>yuma serve</code> for a few hours and it fills in.</p>'
    rows = [(f"{h:02d}:00", v, f"{v:.0f}%") for h, v in enumerate(m["hod"]) if v is not None]
    apps = "".join(f'<tr><td>{_e(r["name"])}</td><td class="num">{_e(hb(r["avg"]))}</td>'
                   f'<td class="num">{_e(hb(r["peak"]))}</td><td class="num">{r["busiest"]:02d}:00</td></tr>'
                   for r in m["apps"])
    notes = "".join(f"<li>{_e(t)}</li>" for t in m["insights"])
    return (f'<p class="muted">Average RAM used per hour of day, from {m["hours"]} hours of samples '
            f'(highest sample {m["peak_pct"]:.0f}%).</p>{_bars(rows)}'
            f'<ul>{notes}</ul>'
            + _tbl(f'<tr><th>App</th><th class="num">Average</th><th class="num">Peak</th>'
                   f'<th class="num">Busiest hour</th></tr>{apps}'))


def _family_section(d: ReportData) -> str:
    full = [s for s in d.snaps if s.full]
    if not full:
        return '<p class="muted">No full snapshot yet. Run <code>yuma snapshot</code>.</p>'
    cur = full[-1]
    ranked = sorted(cur.families.values(), key=lambda f: -f.bytes)[:15]
    bars = _bars([(f.family, f.bytes, f"{hb(f.bytes)}, {f.files:,} files") for f in ranked])
    trend = {o.family: o.trend for o in d.digest.offenders if o.trend}
    rows = "".join(
        f'<tr><td>{_e(f.family)}</td><td class="num">{f.entries:,}</td><td class="num">{f.files:,}</td>'
        f'<td class="num">{_e(hb(f.bytes))}</td><td>{_e(_ts(f.newest))}</td>'
        f'<td><span class="tag {trend.get(f.family, "")}">{_e(trend.get(f.family, ""))}</span></td></tr>'
        for f in ranked)
    return (f'<p class="muted">Snapshot of {_e(_ts(cur.ts))}: {hb(cur.total_bytes)} in {cur.total_entries:,} entries.</p>'
            f'{bars}'
            + _tbl(f'<tr><th>Family</th><th class="num">Entries</th><th class="num">Files</th>'
                   f'<th class="num">Size</th><th>Newest</th><th>Trend</th></tr>{rows}'))


def _growth_section(d: ReportData) -> str:
    chart = _line_chart(d.series)
    fixed = [o.family for o in d.digest.offenders if o.trend == "fixed"]
    reg = [o.family for o in d.digest.offenders if o.trend == "regressed"]
    notes = ""
    if fixed:
        notes += f'<p><span class="tag fixed">fixed</span> leak stopped: {_e(", ".join(fixed))}</p>'
    if reg:
        notes += f'<p><span class="tag regressed">regressed</span> leak started or restarted: {_e(", ".join(reg))}</p>'
    return chart + notes


def _flow_section(d: ReportData) -> str:
    leaked = sum(p.leaked for p in d.per_day)
    freed = sum(p.freed for p in d.per_day)
    verdict = ""
    if leaked or freed:
        losing = leaked > freed
        verdict = (f'<p class="{"bad" if losing else "ok"}">Over {d.days} days: {_e(hb(leaked))} leaked, '
                   f'{_e(hb(freed))} freed. '
                   + ("Leaked is more than freed: cleaning is losing, find the source (see family table)."
                      if losing else "Cleaning keeps up.") + "</p>")
    rows = ""
    if d.new_per_day:
        days = sorted({x for v in d.new_per_day.values() for x in v})[-7:]
        head = "".join(f'<th class="num">{_e(x[5:])}</th>' for x in days)
        body = "".join(
            f'<tr><td>{_e(f)}</td>' + "".join(f'<td class="num">{v.get(x, 0)}</td>' for x in days) + "</tr>"
            for f, v in d.new_per_day.items())
        rows = '<h3>New entries per day</h3>' + _tbl(f'<tr><th>Family</th>{head}</tr>{body}')
    return _flow_chart(d.per_day) + verdict + rows


def _age_section(d: ReportData) -> str:
    a = d.analysis
    if a is None:
        return '<p class="muted">Not measured (report ran with --no-analyze).</p>'
    rows = _bars([(b.label, b.bytes, f"{hb(b.bytes)}, {b.files:,} files") for b in a.ages])
    safe = a.bytes_older_than(d.min_age_days)
    blocked = a.total_bytes - safe
    locked = 0
    if d.runs:
        locked = d.runs[-1]["locked_bytes"] or 0
    return (rows + f'<p>With <code>--min-age-days {d.min_age_days:g}</code>: <b>{_e(hb(safe))}</b> is old enough to clean, '
            f'<b>{_e(hb(blocked))}</b> is held back by the age cutoff.'
            + (f' The last real clean could not remove {_e(hb(locked))} because files were locked.' if locked else '')
            + '</p><p class="muted">Bucket edges are 1, 7, 30 and 365 days, so the figure rounds down to an edge '
              'and never overstates what is safe.</p>')


def _copy_btn(text: str) -> str:
    return f'<button type="button" class="copy" data-copy="{_e(text)}" title="Copy to clipboard">Copy</button>'


def _tbl(inner: str) -> str:
    return f'<div class="tbl-wrap"><table>{inner}</table></div>'


def _locked_section(d: ReportData) -> str:
    out = ""
    if d.orphans:
        rows = "".join(
            f'<tr><td>{_e(o["name"])}</td><td class="num">{o["count"]}</td><td class="num">{o["age_h"]:.1f} h</td>'
            f'<td>{_e(", ".join(o["procs"]))}</td></tr>' for o in d.orphans)
        out += ('<h3>Orphan process groups (parent is dead, nothing will clean these up)</h3>'
                + _tbl(f'<tr><th>Entry</th><th class="num">Procs</th><th class="num">Age</th><th>Processes</th></tr>{rows}')
                + '<p>Fix: <code>yuma reap --execute --clean</code> ' + _copy_btn("yuma reap --execute --clean") + '</p>')
    else:
        out += '<p class="ok">No orphan process groups.</p>'
    if d.locked:
        rows = "".join(
            f'<tr><td class="path">{_e(x["path"])} {_copy_btn(x["path"])}</td><td class="num">{_e(hb(x["size"]))}</td>'
            f'<td>{_e(", ".join(x["owners"]) or x["reason"])}</td></tr>' for x in d.locked)
        out += ('<h3>Locked files from recent cleans</h3>'
                + _tbl(f'<tr><th>File</th><th class="num">Size</th><th>Held by</th></tr>{rows}'))
    else:
        out += '<p class="muted">No locked files recorded in recent cleans.</p>'
    return out


def _effect_section(d: ReportData) -> str:
    if not d.runs:
        return '<p class="muted">No real clean recorded yet. Runs are logged by <code>yuma clean --execute</code> and <code>yuma watch</code>.</p>'
    rows = "".join(
        f'<tr><td>{_e(_ts(r["ts"]))}</td><td>{_e(r["source"])}</td><td>{_e(r["target"])}</td>'
        f'<td class="num">{_e(hb(r["bytes_freed"]))}</td><td class="num">{r["files"] or 0:,}</td>'
        f'<td class="num">{r["locked"] or 0:,}</td><td class="num">{(r["duration_s"] or 0):.1f}s</td>'
        f'<td class="num">{((r["scanned"] or 0) / r["duration_s"]) if r["duration_s"] else 0:,.0f}</td></tr>'
        for r in reversed(d.runs[-15:]))
    tot = sum(r["bytes_freed"] or 0 for r in d.runs)
    return (f'<p>{len(d.runs)} run(s), {_e(hb(tot))} freed in total.</p>'
            + _tbl(f'<tr><th>When</th><th>By</th><th>Target</th><th class="num">Freed</th><th class="num">Files</th>'
                   f'<th class="num">Locked</th><th class="num">Time</th><th class="num">Files/s</th></tr>{rows}')
            + f'<h3>Throughput</h3>{_throughput_chart(d.runs)}'
            '<p class="muted">Files per second drifting down while workers stay the same points at antivirus '
            'scanning the temp folder.</p>')


def _quarantine_section(d: ReportData) -> str:
    q = d.quarantine
    if not q or not q["runs"]:
        return '<p class="muted">Quarantine is empty.</p>'
    rows = "".join(
        f'<tr><td>{_e(r["run"])}</td><td class="num">{r["files"]:,}</td><td class="num">{_e(hb(r["bytes"]))}</td>'
        f'<td class="num">{r["restored"]:,}</td><td class="num">{max(0, r["days_left"]):.1f}</td></tr>'
        for r in q["runs"])
    rate = q["restore_rate"]
    verdict = ""
    if rate == 0 and len(q["runs"]) >= 3 and d.restore_events == 0:
        verdict = ('<p class="ok">Nothing was ever restored across '
                   f'{len(q["runs"])} runs. Consider <code>--keep-days</code> lower, or deleting directly.</p>')
    return (f'<p>{_e(hb(q["bytes"]))} held in {len(q["runs"])} run(s), oldest {_e(_ts(q["oldest"]))}, next auto-purge in '
            f'{max(0, q["next_purge_days"]):.1f} days (keep {d.keep_days}). Runs with a restore: '
            f'{q["runs_with_restore"]} ({d.restore_events} restore command(s) logged).</p>{verdict}'
            + _tbl(f'<tr><th>Run</th><th class="num">Files</th><th class="num">Size</th>'
                   f'<th class="num">Restored</th><th class="num">Days left</th></tr>{rows}'))


def _excluded_section(d: ReportData) -> str:
    a = d.analysis
    if a is None:
        return '<p class="muted">Not measured (report ran with --no-analyze).</p>'
    links = f'<p class="muted">{a.links_skipped} junction/symlink entr{"y" if a.links_skipped == 1 else "ies"} skipped (never followed).</p>'
    if not a.excluded:
        return '<p>No top-level temp entry is hidden by an exclude.</p>' + links
    rows = "".join(f'<tr><td>{_e(e.name)}</td><td>{_e(e.matched_by)}</td><td class="num">{_e(hb(e.bytes))}</td>'
                   f'<td class="num">{e.files:,}</td></tr>' for e in a.excluded)
    hidden = sum(e.bytes for e in a.excluded)
    skipped = sum(r["skipped_excluded"] or 0 for r in d.runs[-5:])
    return (f'<p>{_e(hb(hidden))} sits in excluded entries that yuma never cleans. If this grows, an exclude is hiding real bloat.</p>'
            + _tbl(f'<tr><th>Entry</th><th>Excluded by</th><th class="num">Size</th><th class="num">Files</th></tr>{rows}')
            + (f'<p class="muted">Excluded items skipped in the last 5 runs: {skipped:,}.</p>' if skipped else "") + links)


def _treemap_section(d: ReportData) -> str:
    a = d.analysis
    if a is None or not a.tree.get("children"):
        return '<p class="muted">Not measured (report ran with --no-analyze).</p>'
    data = json.dumps(a.tree, separators=(",", ":")).replace("<", "\\u003c").replace(">", "\\u003e")
    return ('<div id="crumbs" class="muted"></div><svg id="tm" viewBox="0 0 760 380" role="img" aria-label="temp treemap">'
            '</svg><p class="muted">Click a block to drill in, click the path above to go back. Size is bytes on disk.</p>'
            f'<script>const TREE={data};{_TREEMAP_JS}</script>')


_TREEMAP_JS = r"""
(function(){
const W=760,H=380,NS='http://www.w3.org/2000/svg',svg=document.getElementById('tm'),crumbs=document.getElementById('crumbs');
const fmt=n=>n>=1073741824?(n/1073741824).toFixed(2)+' GB':n>=1048576?(n/1048576).toFixed(0)+' MB':(n/1024).toFixed(0)+' KB';
let path=[TREE];
function svgEl(tag,attrs,text){const e=document.createElementNS(NS,tag);
 if(attrs)Object.entries(attrs).forEach(([k,v])=>e.setAttribute(k,String(v)));
 if(text!=null)e.textContent=text;return e;}
function worst(row,side){const s=row.reduce((a,b)=>a+b,0);return Math.max(side*side*Math.max(...row)/(s*s),s*s/(side*side*Math.min(...row)));}
function squarify(items,x,y,w,h){const total=items.reduce((a,b)=>a+b.v,0),k=w*h/total,areas=items.map(i=>i.v*k),out=[];let i=0;
 while(i<items.length){const side=Math.min(w,h);let row=[areas[i]],j=i+1;
  while(j<items.length&&worst(row.concat(areas[j]),side)<=worst(row,side)){row.push(areas[j]);j++;}
  const s=row.reduce((a,b)=>a+b,0);
  if(w>=h){const cw=s/h;let cy=y;row.forEach((a,m)=>{const rh=a/cw;out.push({n:items[i+m],x:x,y:cy,w:cw,h:rh});cy+=rh;});x+=cw;w-=cw;}
  else{const rh=s/w;let cx=x;row.forEach((a,m)=>{const rw=a/rh;out.push({n:items[i+m],x:cx,y:y,w:rw,h:rh});cx+=rw;});y+=rh;h-=rh;}
  i=j;}
 return out;}
function draw(){const node=path[path.length-1];svg.replaceChildren();crumbs.replaceChildren();
 path.forEach((p,i)=>{if(i>0)crumbs.appendChild(document.createTextNode(' / '));
  const a=document.createElement('a');a.href='#';a.textContent=p.name;
  a.onclick=e=>{e.preventDefault();path=path.slice(0,i+1);draw();};crumbs.appendChild(a);});
 crumbs.appendChild(document.createTextNode(' ('+fmt(node.bytes)+')'));
 const kids=(node.children||[]).filter(k=>k.bytes>0).map(k=>({n:k,v:k.bytes})).sort((a,b)=>b.v-a.v);
 if(!kids.length){svg.appendChild(svgEl('text',{x:10,y:24,'class':'axis'},node.name+': '+fmt(node.bytes)+', '+node.files+' files (no further detail)'));return;}
 squarify(kids,0,0,W,H).forEach((r,i)=>{const n=r.n.n,g=svgEl('g'),drill=!!(n.children&&n.children.length);
  const rect=svgEl('rect',{'class':'tm s'+(i%8),x:r.x+1,y:r.y+1,width:Math.max(0,r.w-2),height:Math.max(0,r.h-2),rx:3});
  if(drill){rect.style.cursor='pointer';g.setAttribute('tabindex','0');g.setAttribute('role','button');
   g.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();path.push(n);draw();}};}
  rect.appendChild(svgEl('title',null,n.name+' '+fmt(n.bytes)+' / '+n.files+' files'));g.appendChild(rect);
  if(r.w>70&&r.h>30){g.appendChild(svgEl('text',{'class':'tmt',x:r.x+7,y:r.y+18},n.name.slice(0,Math.floor(r.w/7))));
   g.appendChild(svgEl('text',{'class':'tmt sm',x:r.x+7,y:r.y+33},fmt(n.bytes)));}
  if(drill)g.onclick=()=>{path.push(n);draw();};svg.appendChild(g);});}
draw();})();
"""

_COPY_JS = r"""
function copied(b){const old=b.textContent;b.textContent='Copied';setTimeout(()=>{b.textContent=old},1400)}
function fallbackCopy(value,b){const t=document.createElement('textarea');t.value=value;t.style.position='fixed';t.style.opacity='0';document.body.appendChild(t);t.select();
 try{if(document.execCommand('copy'))copied(b);else throw new Error()}catch(e){b.textContent='Copy failed'}finally{t.remove()}}
document.addEventListener('click',e=>{const b=e.target.closest('button.copy');if(!b)return;const value=b.dataset.copy||'';
 if(navigator.clipboard)navigator.clipboard.writeText(value).then(()=>copied(b)).catch(()=>fallbackCopy(value,b));else fallbackCopy(value,b)});
document.querySelectorAll('button.section-toggle').forEach(b=>b.onclick=()=>{const body=document.getElementById(b.getAttribute('aria-controls'));const open=!body.hidden;body.hidden=open;b.setAttribute('aria-expanded',String(!open));b.textContent=open?'+':'−'});
document.querySelectorAll('.tbl-wrap table').forEach(table=>{const labels=Array.from(table.querySelectorAll('tr:first-child th')).map(th=>th.textContent.trim());if(!labels.length)return;table.classList.add('mobile-card');
 Array.from(table.querySelectorAll('tr')).slice(1).forEach(tr=>Array.from(tr.children).forEach((td,i)=>td.dataset.label=labels[i]||''))});
const theme=document.getElementById('theme'),saved=localStorage.getItem('yuma-theme')||'system';theme.value=saved;
function setTheme(v){if(v==='system')document.documentElement.removeAttribute('data-theme');else document.documentElement.dataset.theme=v;localStorage.setItem('yuma-theme',v)}theme.onchange=e=>setTheme(e.target.value);setTheme(saved);
if(location.protocol==='file:')document.getElementById('server-links').hidden=true;
const back=document.getElementById('back-top');back.onclick=()=>scrollTo({top:0,behavior:'smooth'});addEventListener('scroll',()=>back.hidden=scrollY<500,{passive:true});
"""

_CSS = """
:root{--bg:#fafaf8;--fg:#1c1c1a;--mut:#6b6b66;--line:#0002;--card:#fff;--ok:#15803d;--bad:#b91c1c;--warn:#b45309;
--s0:#2563eb;--s1:#dc2626;--s2:#16a34a;--s3:#d97706;--s4:#7c3aed;--s5:#0891b2;--s6:#db2777;--s7:#65a30d;--accfg:#fff}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#151514;--fg:#e8e8e4;--mut:#9a9a93;--line:#fff3;--card:#1e1e1c;
--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;--s0:#60a5fa;--s1:#f87171;--s2:#4ade80;--s3:#fbbf24;--s4:#a78bfa;--s5:#22d3ee;--s6:#f472b6;--s7:#a3e635}}
:root[data-theme=dark]{--bg:#151514;--fg:#e8e8e4;--mut:#aaa9a2;--line:#fff3;--card:#1e1e1c;--ok:#4ade80;--bad:#f87171;--warn:#fbbf24;--s0:#60a5fa;--s1:#f87171;--s2:#4ade80;--s3:#fbbf24;--s4:#a78bfa;--s5:#22d3ee;--s6:#f472b6;--s7:#a3e635}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:860px;margin:0 auto;padding:1rem 16px 3rem}h1{font-size:1.4rem;margin:1rem 0 .2rem}
h2{font-size:1.1rem;margin:0 0 .6rem}h3{font-size:.95rem;margin:1rem 0 .3rem}
section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:1rem;margin:1rem 0}
.report-top{position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;gap:12px;background:color-mix(in srgb,var(--bg) 94%,transparent);backdrop-filter:blur(8px);padding:.4rem 0}.toc{display:flex;gap:.35rem .8rem;overflow-x:auto;white-space:nowrap;padding:.5rem 0}.section-head{display:flex;align-items:center;justify-content:space-between}.section-toggle{min-width:36px;min-height:36px;font:inherit;font-size:20px;color:var(--fg);background:transparent;border:1px solid var(--line);border-radius:7px;cursor:pointer}.back-top{position:fixed;right:18px;bottom:18px;min-height:40px;background:var(--s0);color:#fff;border:0;border-radius:999px;padding:.45rem .8rem;cursor:pointer}
svg{width:100%;height:auto;display:block}.grid{stroke:var(--line)}.axis{fill:var(--mut);font-size:11px}
.tbl-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{border-collapse:collapse;width:100%;margin:.4rem 0}td,th{border-bottom:1px solid var(--line);padding:.3rem .5rem;text-align:left;vertical-align:top}
tr:hover td{background:color-mix(in srgb,var(--fg) 4%,transparent)}
.num{text-align:right;font-variant-numeric:tabular-nums}.muted{color:var(--mut)}.ok{color:var(--ok)}.bad{color:var(--bad)}
.path{word-break:break-all;font-family:ui-monospace,Consolas,monospace;font-size:12px}code{background:var(--line);padding:0 .3em;border-radius:3px}
.copy{font:11px/1.2 system-ui,sans-serif;color:var(--mut);background:transparent;border:1px solid var(--line);border-radius:4px;padding:1px 6px;margin-left:6px;cursor:pointer;vertical-align:middle}
.copy:hover{color:var(--fg);border-color:var(--mut)}:focus-visible{outline:2px solid var(--s0);outline-offset:2px}
.bar{fill:var(--s0)}.leak{fill:var(--s1);background:var(--s1)}.freed{fill:var(--s2);background:var(--s2)}
.pt{fill:transparent;stroke:transparent;cursor:crosshair}.pt:hover{fill:var(--fg)}
.legend{display:flex;flex-wrap:wrap;gap:.3rem 1rem;color:var(--mut);font-size:12px}.sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}
polyline.s0,.sw.s0{stroke:var(--s0);background:var(--s0)}polyline.s1,.sw.s1{stroke:var(--s1);background:var(--s1)}
polyline.s2,.sw.s2{stroke:var(--s2);background:var(--s2)}polyline.s3,.sw.s3{stroke:var(--s3);background:var(--s3)}
polyline.s4,.sw.s4{stroke:var(--s4);background:var(--s4)}polyline.s5,.sw.s5{stroke:var(--s5);background:var(--s5)}
polyline.s6,.sw.s6{stroke:var(--s6);background:var(--s6)}polyline.s7,.sw.s7{stroke:var(--s7);background:var(--s7)}
rect.tm.s0{fill:var(--s0)}rect.tm.s1{fill:var(--s1)}rect.tm.s2{fill:var(--s2)}rect.tm.s3{fill:var(--s3)}
rect.tm.s4{fill:var(--s4)}rect.tm.s5{fill:var(--s5)}rect.tm.s6{fill:var(--s6)}rect.tm.s7{fill:var(--s7)}
.tmt{fill:#fff;font-size:12px;pointer-events:none}.tmt.sm{font-size:10px;opacity:.9}
.tag{font-size:11px;padding:0 .4em;border-radius:3px}.tag.fixed{color:var(--ok)}.tag.regressed{color:var(--bad)}.tag.ongoing{color:var(--warn)}
.score{display:flex;align-items:baseline;gap:.6rem}.score b{font-size:3rem;line-height:1}.score.good b{color:var(--ok)}
.score.fair b{color:var(--warn)}.score.poor b{color:var(--bad)}.score span{color:var(--mut)}
@media (prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;transition:none!important;animation:none!important}}
@media(max-width:680px){main{padding-inline:10px}.report-top{align-items:flex-start}.tbl-wrap{overflow:visible}table.mobile-card,table.mobile-card tbody{display:block}table.mobile-card tr:first-child{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}table.mobile-card tr{display:block;border:1px solid var(--line);border-radius:8px;padding:.35rem;margin:.55rem 0}table.mobile-card td{display:grid;grid-template-columns:8rem minmax(0,1fr);gap:.5rem;border:0;text-align:left;padding:.25rem .4rem;word-break:break-word}table.mobile-card td::before{content:attr(data-label);color:var(--mut);font-size:12px;font-weight:600}}
@media print{body{background:#fff;color:#000}section{break-inside:avoid;border-color:#ccc}.copy{display:none}}
"""


def render_report(d: ReportData) -> str:
    has_full = any(s.full for s in d.snaps)
    secs = [
        ("Health", _health_section(d), False),
        ("RAM by hour of day", _memory_section(d), not d.memory.get("hours")),
        ("Who bloats me: temp by family", _family_section(d), not d.series),
        ("Growth per family", _growth_section(d), not (d.digest.offenders or d.new_per_day)),
        ("Leaked versus freed per day", _flow_section(d), not (has_full or d.runs)),
        ("Where the space is: treemap", _treemap_section(d), d.analysis is None or not d.analysis.tree.get("children")),
        ("Age of files", _age_section(d), d.analysis is None or not d.analysis.total_files),
        ("Locked files and orphan processes", _locked_section(d), not (d.locked or d.orphans)),
        ("Cleanup effectiveness", _effect_section(d), not d.runs),
        ("Quarantine health", _quarantine_section(d), not d.quarantine.get("runs")),
        ("Excluded and skipped", _excluded_section(d), d.analysis is None or not (d.analysis.excluded or d.analysis.links_skipped)),
    ]
    rendered = []
    for i, (title, content, empty) in enumerate(secs):
        sid, bid = f"section-{i}", f"section-body-{i}"
        rendered.append(f'<section id="{sid}" class="{"empty" if empty else ""}"><div class="section-head">'
                        f'<h2>{_e(title)}</h2><button class="section-toggle" aria-controls="{bid}" '
                        f'aria-expanded="{"false" if empty else "true"}" aria-label="Toggle {_e(title)}">'
                        f'{"+" if empty else "−"}</button></div><div id="{bid}"{" hidden" if empty else ""}>{content}</div></section>')
    body = "".join(rendered)
    toc = '<nav class="toc" aria-label="Report sections">' + "".join(
        f'<a href="#section-{i}">{_e(title)}</a>' for i, (title, _content, _empty) in enumerate(secs)) + '</nav>'
    dg = d.digest
    summary = (f"{len(d.snaps)} snapshots, {_e(hb(dg.freed_bytes))} freed by automatic actions, "
               f"{dg.reaped_groups} orphan group(s) reaped, {dg.alerts} alert(s)")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>yuma report</title>'
            f'<style>{_CSS}</style></head><body><main><div class="report-top"><h1>yuma report</h1>'
            f'<div><span id="server-links"><a href="/">live</a> &middot; <a href="/startup">startup</a> &middot; </span>'
            f'<select id="theme" aria-label="Color theme"><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select></div></div>{toc}'
            f'<p class="muted">Last {d.days} days, generated {_e(_ts(d.generated))}. {summary}.</p>'
            f'{body}<button id="back-top" class="back-top" hidden>Back to top</button></main><script>{_COPY_JS}</script></body></html>')
