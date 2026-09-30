"""Who makes a family? Facts from disk (creation times, rate) and from live processes."""
import os
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from yuma.families import family_of
from yuma.procs import ProcInfo, describe, held_entries, find_orphans
from yuma.snapshot import list_entries

MAX_ENTRIES = 20000


@dataclass
class Attribution:
    family: str
    entries: int = 0
    first_created: float | None = None
    last_created: float | None = None
    per_day: dict[str, int] = field(default_factory=dict)  # yyyy-mm-dd -> new entries
    holders: list[str] = field(default_factory=list)  # live processes holding an entry
    orphaned: bool = False  # the holders' parents are gone: nobody will clean up
    examples: list[str] = field(default_factory=list)


def attribute(family: str, roots: list[str], procs: list[ProcInfo], now: float | None = None) -> Attribution:
    now = now if now is not None else time.time()
    att = Attribution(family=family)
    created: list[float] = []
    names: dict[str, str] = {}
    for path, name, st in list_entries(roots):
        if len(created) >= MAX_ENTRIES:
            break
        if family_of(name) != family:
            continue
        names[os.path.normcase(path)] = name
        created.append(st.st_ctime)  # creation time on Windows
        if len(att.examples) < 3:
            att.examples.append(name)
    att.entries = len(created)
    if created:
        att.first_created, att.last_created = min(created), max(created)
        days = Counter(datetime.fromtimestamp(c).strftime("%Y-%m-%d") for c in created)
        att.per_day = dict(sorted(days.items()))

    held = held_entries(procs, roots)
    holders: dict[int, ProcInfo] = {}
    for entry, plist in held.items():
        if entry in names:
            for p in plist:
                holders[p.pid] = p
    att.holders = [describe(p) for p in sorted(holders.values(), key=lambda p: p.pid)[:8]]
    mine = [o for o in find_orphans(procs, roots) if o.entry_path in names]
    att.orphaned = bool(mine)
    return att


def make_fix_prompt(att: Attribution) -> str:
    """A ready-to-paste prompt for the Claude Code session in the repo that owns the tool."""
    days = ", ".join(f"{d}: {n}" for d, n in list(att.per_day.items())[-7:]) or "n/a"
    holders = "\n".join(f"  - {h}" for h in att.holders) or "  - none running right now"
    return (
        f"Fix a temp-directory leak in this repo. A tool of mine creates `{att.family}` entries in %TEMP% "
        f"(Windows) and never removes them.\n\n"
        f"Evidence (from yuma):\n"
        f"- {att.entries} leftover entries, e.g. {', '.join(att.examples)}\n"
        f"- new entries per day: {days}\n"
        f"- processes still holding entries:\n{holders}\n"
        f"- orphaned (their parent process is dead): {'yes' if att.orphaned else 'no'}\n\n"
        "Do this:\n"
        "1. Grep the repo for where this name pattern and any tempfile/mkdtemp/--user-data-dir are created; "
        "list file:line before editing.\n"
        "2. Route every scratch dir through one context manager that always deletes it on success, "
        "exception, Ctrl+C and timeout (retry with backoff on Windows file locks, never crash on cleanup).\n"
        "3. Kill the whole child process tree (taskkill /T /F or a Job Object with KILL_ON_JOB_CLOSE) "
        "before deleting the dir; register atexit and SIGINT/SIGTERM/SIGBREAK handlers.\n"
        "4. Write an owner marker (pid + start time) in each dir and sweep stale ones at startup.\n"
        "5. Add tests: dir gone after normal exit, exception and simulated kill.\n"
        "6. Verify: run the tool once, confirm no new entry and no orphan process remains.\n"
    )
