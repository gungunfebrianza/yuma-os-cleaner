"""One number for "how is my machine doing", from temp size, leak rate, orphans, locked ratio, free disk,
startup load and memory pressure.

Penalties add up to 100, so the score is 100 minus what is wrong. Each part is explained so the
score is never a black box.
"""
from dataclasses import dataclass, field

from yuma.policy import Policy
from yuma.snapshot import Snapshot

GB = 1024**3
WEIGHTS = {"temp size": 25, "leak rate": 15, "orphans": 15, "locked files": 10, "free disk": 10, "startup": 10,
           "memory": 15}


@dataclass
class Part:
    name: str
    penalty: float
    max_penalty: int
    detail: str


@dataclass
class Health:
    score: int
    grade: str  # good | fair | poor
    parts: list[Part] = field(default_factory=list)


def _clamp(x: float) -> float:
    return max(0.0, min(1.0, x))


def leak_bytes_per_day(snaps: list[Snapshot], now: float, days: float = 3.0) -> float:
    """Growth counted, cleaning ignored: sum of positive steps between full snapshots."""
    full = [s for s in snaps if s.full and s.ts >= now - days * 86400]
    if len(full) < 2:
        return 0.0
    inflow = sum(max(0, b.total_bytes - a.total_bytes) for a, b in zip(full, full[1:]))
    span = max(full[-1].ts - full[0].ts, 3600.0)
    return inflow / span * 86400


def compute_health(policy: Policy, snaps: list[Snapshot], orphan_groups: int, runs: list[dict],
                   now: float, startup: dict | None = None, memory: dict | None = None) -> Health:
    """`startup` is startup.boot_cost(): enabled apps, high-impact ones and estimated boot delay.
    `memory` is the live memory view: percent used, commit charge, leak and spike suspects."""
    parts: list[Part] = []
    last = snaps[-1] if snaps else None
    last_full = next((s for s in reversed(snaps) if s.full), None)

    size = last_full.total_bytes if last_full else 0
    ratio = size / (policy.temp_gb * GB)
    parts.append(Part("temp size", WEIGHTS["temp size"] * _clamp((ratio - 0.2) / 0.8), WEIGHTS["temp size"],
                      f"{size / GB:.1f} GB of {policy.temp_gb:g} GB limit" if last_full else "no full snapshot yet"))

    leak = leak_bytes_per_day(snaps, now)
    leak_ratio = leak / (policy.temp_gb * GB / 7)  # filling the limit within a week is the worst case
    parts.append(Part("leak rate", WEIGHTS["leak rate"] * _clamp(leak_ratio), WEIGHTS["leak rate"],
                      f"{leak / 1024**2:.0f} MB/day of new temp data"))

    parts.append(Part("orphans", min(WEIGHTS["orphans"], 10.0 * orphan_groups), WEIGHTS["orphans"],
                      f"{orphan_groups} orphan process group(s)"))

    real = [r for r in runs if not r.get("dry_run") and r.get("bytes_expected")]
    if real:
        r = real[-1]
        lr = (r["locked_bytes"] or 0) / r["bytes_expected"]
        parts.append(Part("locked files", WEIGHTS["locked files"] * _clamp(lr / 0.3), WEIGHTS["locked files"],
                          f"{lr:.0%} of the last clean was locked"))
    else:
        parts.append(Part("locked files", 0.0, WEIGHTS["locked files"], "no clean run recorded yet"))

    if last and last.disk_bytes:
        low = policy.low_disk_gb * GB
        pen = WEIGHTS["free disk"] * _clamp((3 * low - last.free_bytes) / (2 * low)) if low else 0.0
        parts.append(Part("free disk", pen, WEIGHTS["free disk"], f"{last.free_bytes / GB:.1f} GB free"))
    else:
        parts.append(Part("free disk", 0.0, WEIGHTS["free disk"], "unknown"))

    if startup:
        # 12+ apps or ~20 s of estimated boot delay is the worst case; unsigned/suspicious entries count extra
        load = max(_clamp((startup["enabled"] - 4) / 10), _clamp(startup["est_seconds"] / 20))
        pen = WEIGHTS["startup"] * _clamp(load + 0.3 * min(startup.get("suspicious", 0), 2))
        parts.append(Part("startup", pen, WEIGHTS["startup"],
                          f"{startup['enabled']} startup apps, ~{startup['est_seconds']:g}s boot delay"
                          + (f", {startup['suspicious']} suspicious" if startup.get("suspicious") else "")))
    else:
        parts.append(Part("startup", 0.0, WEIGHTS["startup"], "not scanned"))

    if memory:
        # 70% RAM is fine, 95% is the worst case; so is commit charge from 75% to 95% of the limit
        lim = memory.get("commit_limit") or 0
        commit = memory["commit_total"] / lim if lim else 0.0
        load = max(_clamp((memory["percent"] - 70) / 25), _clamp((commit - 0.75) / 0.2))
        finds = len(memory.get("leaks", [])) + len(memory.get("spikes", []))
        pen = WEIGHTS["memory"] * _clamp(load + 0.25 * min(finds, 2))
        parts.append(Part("memory", pen, WEIGHTS["memory"],
                          f"RAM {memory['percent']:.0f}% used" + (f", commit {commit:.0%}" if lim else "")
                          + (f", {finds} leak/spike suspect(s)" if finds else "")))
    else:
        parts.append(Part("memory", 0.0, WEIGHTS["memory"], "not sampled"))

    score = max(0, round(100 - sum(p.penalty for p in parts)))
    return Health(score, "good" if score >= 80 else "fair" if score >= 60 else "poor", parts)
