"""Unified observation layer: one ProcessSnapshot and one-pass DiskInventory shared across
`status`, `rescue`, `watch`, `health`, and policy simulation.

Eliminates redundant process-table enumerations and repeated filesystem walks while ensuring
consistent disk_size() + hardlink-dedup byte accounting everywhere.
"""
import os
import time
from dataclasses import dataclass, field

from yuma import live
from yuma import procs as procs_mod
from yuma.cleaner import CleanPlan
from yuma.policy import Policy


@dataclass
class ProcessSnapshot:
    """Single point-in-time process view reused across orphan, live-folder, and memory checks."""
    ts: float
    procs: list[procs_mod.ProcInfo] = field(default_factory=list)
    _live_procs: list[live.Proc] | None = field(default=None, repr=False)

    @classmethod
    def capture(cls, *, stop=None) -> "ProcessSnapshot":
        return cls(ts=time.time(), procs=procs_mod.list_procs(stop=stop))

    def live_procs(self) -> list[live.Proc]:
        if self._live_procs is None:
            self._live_procs = live.processes(self.procs)
        return self._live_procs


@dataclass
class RescueCandidate:
    """One ranked reclaimable item for goal-seeking rescue (`yuma rescue --goal 20GB`)."""
    step: str  # stale | temp | scratch | builds | caches
    label: str
    bytes: int
    safety_score: float  # higher = safer / cheaper to reclaim first
    payload: object = None


def rank_for_goal(stale_folders, temp_plan: CleanPlan | None, idle_sessions, build_items,
                  cache_items, goal_bytes: int) -> dict:
    """Select the safest, cheapest-to-rebuild subset of candidates that reaches `goal_bytes`.
    Priority order: stale temp -> old loose temp -> instant/fast builds & task outputs ->
    idle scratch sessions -> heavy builds -> package caches."""
    cands: list[RescueCandidate] = []
    now = time.time()
    for f in stale_folders:
        age_h = max(0.0, (now - f.newest) / 3600)
        cands.append(RescueCandidate("stale", f.name, f.bytes, 100.0 + min(age_h, 200.0), f))
    if temp_plan and len(temp_plan.items):
        total_temp = sum(it[1] for it in temp_plan.items)
        if total_temp:
            cands.append(RescueCandidate("temp", f"{len(temp_plan.items)} old temp file(s)", total_temp, 95.0, temp_plan))
    for b in build_items:
        tier_bonus = {"instant": 90.0, "fast": 70.0, "heavy": 40.0}.get(b.cost, 60.0)
        cands.append(RescueCandidate("builds", f"{b.kind}: {os.path.basename(b.path)}", b.bytes, tier_bonus, b))
    for s in idle_sessions:
        age_h = max(0.0, (now - s.last_active) / 3600)
        cands.append(RescueCandidate("scratch", f"session {s.project}/{s.id[:8]}", s.bytes, 60.0 + min(age_h / 24, 25.0), s))
    for c in cache_items:
        cands.append(RescueCandidate("caches", f"{c.cache.name} cache", c.bytes, 30.0, c))

    cands.sort(key=lambda x: (-x.safety_score, -x.bytes))
    chosen: dict[str, list] = {"stale": [], "temp": [], "scratch": [], "builds": [], "caches": []}
    accum = 0
    for c in cands:
        if accum >= goal_bytes:
            break
        chosen[c.step].append(c.payload)
        accum += c.bytes
    return {"chosen": chosen, "selected_bytes": accum, "goal_bytes": goal_bytes, "met": accum >= goal_bytes}


def suggest_policy(store, *, days: int = 7, min_mb: float = 100.0, now: float | None = None) -> list[dict]:
    """Analyze snapshot + orphan history in `store` and propose concrete [[rule]] stanzas with
    estimated weekly savings and safety confidence."""
    from yuma.digest import build_digest

    now = now if now is not None else time.time()
    dg = build_digest(store, days=days, now=now)
    events = store.events(since=now - days * 86400, limit=5000)
    orphan_fams = {e.get("family") for e in events if e["kind"] in ("reap", "reap-suggest") and e.get("family")}
    scale = 7.0 / max(days, 1)
    proposals = []
    for o in dg.offenders:
        if o.family.startswith("claude:") or o.family == "(total)":
            continue
        weekly_bytes = int(o.inflow_bytes * scale)
        if weekly_bytes < min_mb * 1024**2 and o.inflow_entries < 20:
            continue
        # Convert normalized family name into a safe glob match
        glob = o.family.replace("<guid>", "*").replace("<rnd>", "*").replace("#", "*")
        while "**" in glob:
            glob = glob.replace("**", "*")
        if not glob or glob == "*":
            continue
        has_orphans = o.family in orphan_fams
        age = 1.0 if (o.trend == "regressed" or weekly_bytes >= 1024**3) else 3.0
        proposals.append({
            "family": o.family,
            "match": glob,
            "age_days": age,
            "mode": "quarantine",
            "reap": "suggest" if has_orphans else "off",
            "est_weekly_bytes": weekly_bytes,
            "inflow_entries": o.inflow_entries,
            "trend": o.trend or "active",
            "toml": (f'[[rule]]\nmatch = "{glob}"\nage_days = {age:g}\nmode = "quarantine"\n'
                     + ('reap = "suggest"\n' if has_orphans else "")),
        })
    proposals.sort(key=lambda p: -p["est_weekly_bytes"])
    return proposals[:10]


def simulate_policy(policy: Policy, store, *, days: int = 7, now: float | None = None) -> dict:
    """Replay `policy` against historical full snapshots from the last `days` days to estimate
    what the policy would have quarantined, deleted, or suggested."""
    now = now if now is not None else time.time()
    snaps = store.snapshots(since=now - days * 86400, full_only=True)
    if not snaps:
        return {"days": days, "snapshots": 0, "matched": [], "quarantine_bytes": 0, "delete_bytes": 0, "suggest_bytes": 0}
    latest = snaps[-1]
    by_fam: dict[str, dict] = {}
    q_bytes = d_bytes = s_bytes = 0
    for name, f in latest.families.items():
        if name.startswith("claude:") or name == "(total)":
            continue
        rule = policy.rule_for(f.sample or name)
        if rule is None or rule.level() < 1:
            continue
        # Estimate bytes from inflow over window + current resting size
        inflow = 0
        for a, b in zip(snaps, snaps[1:]):
            cur_b = b.families[name].bytes if name in b.families else 0
            prev_b = a.families[name].bytes if name in a.families else 0
            if cur_b > prev_b:
                inflow += cur_b - prev_b
        est = max(f.bytes, inflow)
        if rule.mode == "quarantine":
            q_bytes += est
        elif rule.mode == "delete":
            d_bytes += est
        elif rule.mode == "suggest":
            s_bytes += est
        by_fam[name] = {"family": name, "rule": rule.match, "mode": rule.mode, "age_days": rule.age_days,
                        "current_bytes": f.bytes, "est_period_bytes": est}
    matched = sorted(by_fam.values(), key=lambda x: -x["est_period_bytes"])
    return {
        "days": days,
        "snapshots": len(snaps),
        "matched": matched,
        "quarantine_bytes": q_bytes,
        "delete_bytes": d_bytes,
        "suggest_bytes": s_bytes,
    }
