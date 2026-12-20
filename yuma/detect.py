"""Leak detection over snapshot history. Read-only: turns snapshots into alerts."""
import statistics
from dataclasses import dataclass

from yuma.policy import Policy
from yuma.snapshot import Snapshot

MB = 1024**2
GB = 1024**3
BASELINE_SNAPSHOTS = 20
MIN_BASELINE = 5


@dataclass
class Alert:
    key: str
    kind: str  # temp-size | low-disk | disk-drop | rate | new-family | spike
    message: str
    family: str | None = None
    severity: str = "warn"


def _hb(n: float) -> str:
    return f"{n / GB:.1f} GB" if n >= GB else f"{n / MB:.0f} MB"


def _growers(ref: Snapshot, cur: Snapshot, n: int = 3) -> str:
    """'; grew most: a +3.1 GB, b +1.0 GB' from the last full snapshots, or '' without them."""
    if not (ref.full and cur.full):
        return ""
    deltas = sorted(((c.bytes - (ref.families[f].bytes if f in ref.families else 0), f)
                     for f, c in cur.families.items()), reverse=True)
    top = [f"{f} +{_hb(d)}" for d, f in deltas[:n] if d >= 100 * MB]
    return "; grew most: " + ", ".join(top) if top else ""


def detect(prev: list[Snapshot], cur: Snapshot, policy: Policy) -> list[Alert]:
    alerts: list[Alert] = []

    if cur.full and cur.total_bytes >= policy.temp_gb * GB:
        alerts.append(Alert("temp-size", "temp-size",
                            f"temp holds {_hb(cur.total_bytes)} (limit {policy.temp_gb:g} GB)"))
    if cur.disk_bytes and cur.free_bytes < policy.low_disk_gb * GB:
        alerts.append(Alert("low-disk", "low-disk", f"only {_hb(cur.free_bytes)} free on the temp drive",
                            severity="crit"))

    # growth rate against the oldest snapshot inside the last 6h that is at least 10 min old
    window = [s for s in prev if 600 <= cur.ts - s.ts <= 6 * 3600]
    if window:
        ref = window[0]
        # Prefer the oldest FULL snapshot in the window for byte-rate and disk-drop attribution so
        # quick ticks (3 of 4 watch snapshots) don't silently disable byte leak alerts.
        full_ref = next((s for s in window if s.full), None)
        hours = (cur.ts - ref.ts) / 3600
        drop = ref.free_bytes - cur.free_bytes
        if ref.disk_bytes and cur.disk_bytes and drop >= 2 * GB and drop / hours * 24 >= policy.disk_drop_gb_per_day * GB:
            alerts.append(Alert("disk-drop", "disk-drop",
                                f"free space fell {_hb(drop)} in {hours:.1f}h ({_hb(drop / hours * 24)}/day)"
                                + (_growers(full_ref, cur) if full_ref is not None else ""), severity="crit"))
        for fam, c in cur.families.items():
            old = ref.families.get(fam)
            d_entries = c.entries - (old.entries if old else 0)
            if d_entries / hours >= policy.rate_entries_per_hour and d_entries >= 5:
                alerts.append(Alert(f"rate-entries:{fam}", "rate",
                                    f"{fam}: {d_entries} new entries in {hours:.1f}h "
                                    f"({d_entries / hours:.0f}/h)", fam))
            if cur.full and full_ref is not None:
                f_hours = (cur.ts - full_ref.ts) / 3600
                f_old = full_ref.families.get(fam)
                d_bytes = c.bytes - (f_old.bytes if f_old else 0)
                if f_hours > 0 and d_bytes / f_hours >= policy.rate_mb_per_hour * MB:
                    alerts.append(Alert(f"rate-bytes:{fam}", "rate",
                                        f"{fam}: grew {_hb(d_bytes)} in {f_hours:.1f}h "
                                        f"({_hb(d_bytes / f_hours)}/h)", fam))

    # new family and spike need a baseline, or the first run would flag everything
    if len(prev) >= MIN_BASELINE:
        base = prev[-BASELINE_SNAPSHOTS:]
        full_base = [s for s in base if s.full]
        for fam, c in cur.families.items():
            history = [s.families[fam].entries for s in base if fam in s.families]
            full_hist = [s.families[fam].bytes for s in full_base if fam in s.families]
            if not history:
                if c.entries >= policy.new_family_min_entries or c.bytes >= policy.new_family_min_mb * MB:
                    alerts.append(Alert(f"new:{fam}", "new-family",
                                        f"new family {fam}: {c.entries} entries, {_hb(c.bytes)}", fam))
                continue
            # Also catch a brand-new multi-GB 1-entry folder that appeared on a quick tick (bytes=0)
            # and is now measured for the first time on a full tick.
            if cur.full and not full_hist and c.bytes >= policy.new_family_min_mb * MB and len(history) <= 4:
                alerts.append(Alert(f"new:{fam}", "new-family",
                                    f"new family {fam}: {c.entries} entries, {_hb(c.bytes)}", fam))
                continue
            if len(history) >= MIN_BASELINE:
                mean = statistics.fmean(history)
                sd = max(statistics.pstdev(history), 0.1 * mean, 1.0)
                if c.entries > mean + policy.spike_sigma * sd and c.entries - mean >= 10:
                    alerts.append(Alert(f"spike:{fam}", "spike",
                                        f"{fam}: {c.entries} entries vs usual {mean:.0f}", fam))
    return alerts
