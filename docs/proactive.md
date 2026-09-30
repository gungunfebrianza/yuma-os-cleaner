# Proactive mode

yuma can watch your temp folders, find which tool is leaking, and clean up by itself, but only
where a policy rule allows it. Everything is opt-in: with no `policy.toml`, yuma only observes.

State lives in `%LOCALAPPDATA%\yuma\`:

| File | Purpose |
|---|---|
| `yuma.db` | SQLite: snapshot history per family, event log of alerts and actions |
| `policy.toml` | Which families yuma may act on, ages, thresholds |
| `PAUSE` | Kill switch. Exists = no automatic kill, quarantine or delete |
| `quarantine\` | Undo-able holding folder (see `yuma restore`) |
| `sandbox\` | Private temp folders created by `yuma run` |

## Quick start

```powershell
yuma policy --init              # write a starter policy.toml, then edit it
yuma watch --once --dry-run     # one tick: log what it would do, change nothing
yuma events                     # read the decisions
yuma watch --install            # Task Scheduler: every N minutes + at logon
```

Remove with `yuma watch --uninstall`. Stop all actions any time with `yuma pause`.

## How a tick works

`yuma watch` runs these steps in order (`--once` does one pass, for Task Scheduler):

1. **Snapshot.** Top-level entries of the temp roots, grouped by family. Quick (entry counts only)
   every tick, full (files and bytes) when the last full snapshot is older than `full_every_minutes`.
2. **Alerts.** Compared with history, with a cooldown per alert (`alert_cooldown_hours`).
3. **Orphan processes.** Processes still holding a temp entry after their parent died.
4. **Policy clean.** Applies `[[rule]]` entries, gated by triggers and guards below.
5. **Housekeeping.** Sweeps stale `yuma run` folders, prunes history older than 90 days.

### Families

Entries are grouped by the tool that made them. Digits become `#`, random suffixes `<rnd>`,
GUIDs `<guid>`:

| Entry | Family |
|---|---|
| `webscout-crv-tab-profile-65036` | `webscout-crv-tab-profile-#` |
| `wl-browser-zrZvbK` | `wl-browser-<rnd>` |
| `044B140A-76AA-...-517C0A1B2C3D.tmp` | `<guid>.tmp` |
| `msedge_url_fetcher_1234_5678` | `msedge_url_fetcher_#_#` |

### Alerts

| Kind | Fires when |
|---|---|
| `temp-size` | full snapshot total >= `temp_gb` |
| `low-disk` | free space on the temp drive < `low_disk_gb` |
| `rate` | a family gains >= `rate_entries_per_hour` entries/h, or >= `rate_mb_per_hour` MB/h (full snapshots) |
| `new-family` | a family absent from the last 20 snapshots appears with >= `new_family_min_entries` entries or `new_family_min_mb` MB |
| `spike` | entries exceed baseline mean + `spike_sigma` x deviation (and at least 10 more) |

`new-family` and `spike` need at least 5 earlier snapshots, so the first runs do not flag everything.

## Policy

`policy.toml` has a `[general]` section and any number of `[[rule]]` entries. The first rule whose
`match` glob fits the top-level name wins. Names no rule matches are never touched.

```toml
[general]
max_gb_per_run = 5
idle_minutes = 10
low_disk_gb = 10
emergency_age_days = 1
min_gain_mb = 200

[[rule]]
match = "webscout-*"
age_days = 1
mode = "quarantine"
reap = "suggest"
```

Modes, lowest to highest: `observe` (counted only), `suggest` (toast, touch nothing),
`quarantine` (move old files to the holding folder), `delete` (permanent).
`reap` controls orphan processes for that family: `off`, `suggest`, `auto`.

All `[general]` keys and defaults are in `yuma/policy.py` (`Policy`). An unknown key or bad value is
an error, not silently ignored.

## Triggers

`quarantine` and `delete` rules only act when one of these holds; otherwise they degrade to
suggestions:

- **idle**: no keyboard or mouse input for `idle_minutes`
- **emergency**: free space below `low_disk_gb`; rule ages drop to `emergency_age_days`
- **logon**: tick started with `--logon` (the installed logon task does this)
- **manual**: `yuma watch --now`

Even then, a clean that would free less than `min_gain_mb` is skipped, unless emergency or manual.
For "before a build or backup", call `yuma watch --once --now` from that script.

## Safety guarantees

- `PAUSE` file (`yuma pause` / `yuma resume`) stops every kill, quarantine and delete.
  Observation and alerts continue.
- Unmatched names are never touched. Junctions and symlinks are never followed.
- Entries held by a live process are never touched.
- Only files older than the rule's `age_days` move. Recent files in the same folder stay.
- `max_gb_per_run` is a hard cap; entries that would exceed it are skipped and logged as `capped`.
- Every automatic decision is written to the event log. Dry-run decisions are marked and never
  count as freed space.
- Quarantine keeps the way back: `yuma restore <run-id>`.

## Orphan reaper

A group of processes is an orphan when every root of the group (a process whose parent is not in
the group) has a dead parent. A parent that started after its child is treated as dead (PID reuse).

Killing needs all of: the entry matches a rule with `reap = "auto"`, the group is older than
`reap_grace_minutes`, group CPU is at most `reap_max_cpu_percent`, and the PID's start time still
matches when killed. `reap = "suggest"` only alerts. Manual: `yuma reap` (list), `yuma reap --execute`.

## Finding the source of a leak

```powershell
yuma why webscout-crv-tab-profile-65036 --prompt
```

Shows entry count, first and latest creation time, new entries per day, holding processes, and
whether they are orphaned. `--prompt` prints a ready-to-paste Claude Code prompt to fix the tool
in the repo that owns it.

## Prevention: private temp

```powershell
yuma run --app webscout --quota-gb 2 -- python tool.py
```

Runs the command with `TEMP`, `TMP` and `TMPDIR` pointed at a private folder. While it runs, the
oldest files are evicted above the quota. On exit the child process tree is killed and the folder
removed (with retries for file locks). A crashed run leaves an owner marker; `yuma sweep` (and
`watch`) removes folders whose owner is gone. Folders without a marker are never touched.
This only covers tools you launch through `yuma run`.

## Forecast and digest

- `yuma forecast`: linear trend of free space gives days until full. Needs 3+ snapshots over 1h+.
- `yuma digest [--days 7] [--html report.html]`: freed bytes, reaped groups, alert count, top
  offenders by growth inflow (cleaning is not subtracted), and per family a trend:
  `fixed` (inflow dropped below 10% of the first half), `regressed` (started or restarted),
  `ongoing`.

## Command reference

| Command | Purpose |
|---|---|
| `snapshot [--quick] [--top N] [--no-save]` | Temp grouped by family |
| `watch [--once] [--dry-run] [--now] [--logon] [--interval M] [--no-notify]` | The loop |
| `watch --install` / `--uninstall` | Task Scheduler jobs `yuma-watch`, `yuma-watch-logon` |
| `policy [--init] [--force]` | Show or create the policy |
| `why <family> [--prompt]` | Attribution |
| `reap [--execute] [--yes] [--all] [--grace-minutes N]` | Orphan processes |
| `run --app X --quota-gb N -- cmd` | Private, size-capped temp |
| `sweep` | Remove stale private temp folders |
| `forecast` | Disk-full estimate |
| `digest [--days N] [--html path]` | Summary |
| `events [--days N] [--kind K] [--limit N]` | Alert and action log |
| `pause [reason]` / `resume` | Kill switch |

## Limits

- Toast notifications use PowerShell and are best effort; a failure never stops a run.
- Family grouping cannot detect random names made only of lowercase letters.
- Full snapshots walk every file and can take minutes on very large temp folders, which is why
  they run hourly and quick snapshots run every tick.
