"""Saved rescue plans: `yuma rescue` shows a plan and saves it; `yuma rescue --execute --plan ID`
does exactly that plan, without planning again.

Agents and scripts run the plan first and execute second (docs/AGENTS.md), and each of the two
used to measure all of temp, every Claude Code session, every build folder and the caches. With
the plan saved, the second run skips all of that, and it acts on what was shown instead of on a
fresh plan that may differ from it.

What is kept: the folders, sessions and build outputs chosen, the cache names, and the temp-file
list with each file's identity (device, inode, ctime, parent folder), the same list a clean
deletes from after its own confirmation prompt. Nothing here weakens a delete: every file is
checked again when it is removed (still the same file, still old enough, not open by anyone),
folders and sessions are asked again whether a process uses them, and a plan older than
PLAN_TTL_S is refused, so a day-old plan cannot be replayed.
"""
import gzip
import json
import os
import re
import secrets
import time
from dataclasses import asdict
from pathlib import Path

from yuma.builds import Build
from yuma.cleaner import CleanPlan
from yuma.scratch import Session
from yuma.stale import Folder

PLAN_TTL_S = 3600.0  # a plan can be executed for this long after it was made
KEEP_S = 86400.0  # saved plans older than this are deleted when the next one is saved
TEMP_ITEMS_MAX = 250_000  # a longer temp-file list is not saved: the execute step walks temp again
VERSION = 1
_ID = re.compile(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$")


class PlanError(ValueError):
    pass


def plans_dir() -> Path:
    from yuma.paths import state_dir

    d = state_dir() / "plans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def new_id(now: float | None = None) -> str:
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(now or time.time())) + "-" + secrets.token_hex(2)


def _temp_plan_dict(plan: CleanPlan | None) -> dict | None:
    if plan is None or plan.overflow or len(plan.items) > TEMP_ITEMS_MAX:
        return None
    return {"cutoff": plan.cutoff, "roots": list(plan.roots), "scanned": plan.scanned,
            "skipped_age": plan.skipped_age, "skipped_excluded": plan.skipped_excluded,
            "skipped_links": plan.skipped_links,
            "dirs": [[d[0], d[1], list(d[2]) if len(d) > 2 and d[2] is not None else None] for d in plan.dirs],
            "items": [
                ([it[0], it[1], bool(it[2]), it[3], it[4], list(it[5]) if it[5] is not None else None, it[6],
                  it[7], it[8]]
                 if len(it) == 9 else
                 [it[0], it[1], bool(it[2]), it[3], it[4], list(it[5]) if it[5] is not None else None, it[6]])
                for it in plan.items
            ]}


def _temp_plan_from(d: dict | None) -> CleanPlan | None:
    if not d:
        return None
    plan = CleanPlan()
    plan.cutoff = float(d["cutoff"])
    plan.roots = list(d["roots"])
    plan.scanned = int(d["scanned"])
    plan.skipped_age = int(d["skipped_age"])
    plan.skipped_excluded = int(d["skipped_excluded"])
    plan.skipped_links = int(d["skipped_links"])
    plan.dirs = [(p, m, tuple(i) if i is not None else None) for p, m, i in d["dirs"]]
    for row in d["items"]:
        p, sz, ro, dev, ino, pid, ct = row[:7]
        if len(row) >= 9:
            plan.items.append((p, int(sz), bool(ro), int(dev), int(ino), tuple(pid) if pid is not None else None,
                               int(ct), int(row[7]), int(row[8])))
        else:
            plan.items.append((p, int(sz), bool(ro), int(dev), int(ino), tuple(pid) if pid is not None else None,
                               int(ct)))
    return plan


def save(*, params: dict, steps: list, stale: list[Folder], temp_plan: CleanPlan | None, temp_ex: list[str],
         sessions: list[Session], builds: list[Build], caches: list[str], left: list[str],
         now: float | None = None) -> str:
    """Write the plan and return its id. Old plans are removed on the way."""
    now = now if now is not None else time.time()
    pid = new_id(now)
    data = {
        "v": VERSION, "id": pid, "created": now, "params": params,
        "steps": [[n, w, b] for n, w, b in steps], "left": left, "temp_ex": temp_ex, "caches": caches,
        "stale": [{k: v for k, v in asdict(f).items() if k != "users"} for f in stale],
        "sessions": [{k: v for k, v in asdict(s).items() if k not in ("users", "parts")} for s in sessions],
        "builds": [{k: v for k, v in asdict(b).items() if k != "users"} for b in builds],
        "temp": _temp_plan_dict(temp_plan),
    }
    d = plans_dir()
    tmp = d / f".{pid}.tmp"
    with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=3) as fh:
        json.dump(data, fh, separators=(",", ":"))
    os.replace(tmp, d / f"{pid}.json.gz")
    prune(now)
    return pid


def prune(now: float | None = None) -> int:
    now = now if now is not None else time.time()
    removed = 0
    for p in plans_dir().glob("*.json.gz"):
        try:
            if now - p.stat().st_mtime > KEEP_S:
                p.unlink()
                removed += 1
        except OSError:
            pass
    return removed


def latest_id() -> str | None:
    found = sorted(p.name[:-8] for p in plans_dir().glob("*.json.gz") if _ID.match(p.name[:-8]))
    return found[-1] if found else None


def load(plan_id: str, now: float | None = None, ttl_s: float = PLAN_TTL_S) -> dict:
    """The saved plan, with its folders, sessions, builds and temp list rebuilt. PlanError when it
    does not exist, cannot be read, or is too old to act on."""
    now = now if now is not None else time.time()
    if plan_id == "last":
        plan_id = latest_id() or ""
    if not _ID.match(plan_id or ""):
        raise PlanError(f"no such plan: {plan_id!r} (ids look like 20261224-153012-ab12; `last` is the newest)")
    path = plans_dir() / f"{plan_id}.json.gz"
    try:
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise PlanError(f"no such plan: {plan_id} (plans are kept for a day)") from None
    except (OSError, ValueError, EOFError) as e:
        raise PlanError(f"plan {plan_id} cannot be read: {e}") from None
    if data.get("v") != VERSION:
        raise PlanError(f"plan {plan_id} was saved by another yuma version; make a new one")
    age = now - float(data.get("created", 0))
    if not 0 <= age <= ttl_s:
        raise PlanError(f"plan {plan_id} is {age / 60:.0f} min old; plans can be executed for {ttl_s / 60:.0f} min. "
                        f"Run `yuma rescue` again for a fresh one.")
    data["stale"] = [Folder(**f) for f in data["stale"]]
    data["sessions"] = [Session(**s) for s in data["sessions"]]
    data["builds"] = [Build(**b) for b in data["builds"]]
    data["temp"] = _temp_plan_from(data.get("temp"))
    data["steps"] = [tuple(s) for s in data["steps"]]
    data["age_s"] = age
    return data


def consume(plan_id: str) -> None:
    """A plan is executed once: remove it afterwards so it cannot be replayed by mistake."""
    try:
        (plans_dir() / f"{plan_id}.json.gz").unlink()
    except OSError:
        pass
