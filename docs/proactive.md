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
5. **Claude Code scratch, package caches, hibernation file, purge warnings, budgets** (full ticks only).
   See [Scratch and caches](#scratch-and-caches) and [Cadence](#cadence-battery-and-reminders).
6. **Housekeeping.** Sweeps stale `yuma run` folders, prunes history older than 90 days.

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
| `disk-drop` | free space on the temp drive fell >= 2 GB at >= `disk_drop_gb_per_day` over the last 6h; names the families that grew most |
| `rate` | a family gains >= `rate_entries_per_hour` entries/h, or >= `rate_mb_per_hour` MB/h (full snapshots) |
| `new-family` | a family absent from the last 20 snapshots appears with >= `new_family_min_entries` entries or `new_family_min_mb` MB |
| `spike` | entries exceed baseline mean + `spike_sigma` x deviation (and at least 10 more) |

`new-family` and `spike` need at least 5 earlier snapshots, so the first runs do not flag everything.

Full snapshots count each Claude Code session as the family `claude:<project>/<id>`, so `rate`, `new-family`
and `disk-drop` name a session that grows.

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
For "before a build or backup", call `yuma watch --once --now` from that script, or wrap the command:
`yuma run --ensure-free 20G -- <command>` runs `rescue --goal` first when the drive is short.

## Scratch and caches

Neither is a `[[rule]]`: `%TEMP%\claude` is never matched by rules, and caches live outside temp. Both
are set in `[general]` and default to `suggest`, so without a policy file they only toast.

```toml
[general]
scratch_mode = "quarantine"  # observe | suggest | quarantine | delete
scratch_age_days = 3
scratch_emergency_idle_hours = 2
caches_mode = "clear"        # observe | suggest | clear
caches_gb = 2
caches_every_days = 7
```

**Claude Code scratch** (`yuma scratch` by hand). Whole sessions idle for `scratch_age_days` go, oldest
first; in an emergency `scratch_emergency_idle_hours` is enough. A session in use (a process has its newest
files open, works inside it, or names it in its command line) never goes. Same triggers and PAUSE as the policy clean,
`min_gain_mb` applies to the idle sessions' total, and `max_gb_per_run` is shared with the policy clean of the
same tick.

**Package caches** (`yuma caches` by hand). Once the npm, pip, uv, pnpm and yarn caches together pass
`caches_gb`, `clear` runs each tool's own clear command, at most once per `caches_every_days`. It waits for
idle, logon or manual, even in an emergency, so it never pulls a cache from under a running install.
`max_gb_per_run` does not apply: a tool clears its whole cache and the packages download again.
`yuma watch` checks caches; `yuma serve` does not.

**Hibernation file** (`yuma hibernate` by hand). Only ever a suggestion: switching it is a system setting that
needs admin, and the watch task runs unelevated. When the disk is low and `hiberfil.sys` exists, one toast per
`alert_cooldown_hours` names the size and the commands (`off`, or `reduced` to keep Fast Startup). Turn it off
with `hibernate_alerts = false`.

## Cadence, battery and reminders

```toml
[general]
adaptive_ticks = true      # quiet scheduled ticks space themselves out
adaptive_max_factor = 4    # ...up to 4 x interval_minutes
battery_saver = true       # on battery / Low Power Mode: quick snapshot only, extras wait for power
purge_warn_hours = 24      # notify this long before a quarantine run is purged (0 = never)
```

**Adaptive ticks.** The scheduler still starts `yuma watch --once` every `interval_minutes`, but a tick that
follows quiet ones (no alert, action or orphan; temp entries and free space steady over the last ticks) exits at
once until its due time, and each quiet tick doubles the gap up to `adaptive_max_factor`. Anything happening
brings it back to the interval, and a disk below `low_disk_gb` always runs. `--now` and `--logon` never wait.

**Battery saver.** On battery (psutil) or in macOS Low Power Mode, a tick that would take a full snapshot takes a
quick one and skips step 5. Alerts, orphans and the low-disk emergency clean still run.

**Purge warning.** A quarantine run with less than `purge_warn_hours` left before `keep_days` purges it gets one
notification (and an event) with its `yuma restore` command.

**Budgets.** `yuma budget add <folder> <size>`: each full tick measures every budgeted folder and alerts (with
the usual cooldown) when one is over, naming the sub-folders that grew since the previous tick.

**Restore from the notification.** On Windows a notification naming a quarantine run carries a Restore button
(a `yuma://restore/<run>` link registered per user by `watch --install`, handled by the hidden `yuma url`; it
restores without overwriting, like `yuma restore`). On Linux the same comes from a `notify-send` action. macOS
script notifications cannot carry buttons.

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

## Report and health

```powershell
yuma report --open             # one self-contained HTML file, no server
yuma health                    # score 0-100 with the reason for every lost point
yuma locked                    # locked files with the holding process, plus orphan groups
yuma scan --json               # machine-readable, for a daily scheduled task
```

`yuma report` sections: health and disk forecast, temp by family, growth per family (fixed or
regressed), leaked versus freed per day, treemap (click to drill), file age histogram, locked files
and orphans, cleanup effectiveness (freed, time, files per second), quarantine health, and an audit
of excluded folders. Treemap, age histogram and excluded audit come from one fresh walk of temp
(about 30 s for 20 GB); `--no-analyze` skips it. The history sections fill as `watch` and `clean`
run: every clean and scan is stored in the `runs` table, every restore as an event.

- **Health score**: 100 minus penalties for temp size (35), leak rate (25), orphans (20), locked
  ratio of the last clean (10) and free disk (10). `watch` alerts when it drops below
  `health_min_score` (default 60).
- **Age histogram**: buckets at 1, 7, 30 and 365 days. The "safe to clean" figure rounds down to a
  bucket edge, so it never overstates.
- **Lock owners**: Windows Restart Manager, best effort. Empty when the lock is gone or unreadable.
- **Quarantine health**: a file counts as restored when its stored copy left a run that still exists.
  If nothing was restored across 3+ runs the report suggests deleting directly.
- **Excluded audit**: size of top-level entries hidden by excludes (`claude` is always excluded).
- `yuma reap --execute --clean` kills an orphan group, then quarantines the temp entry it held.

## Live monitor (HTTP)

```powershell
yuma serve                     # http://localhost:6666/
yuma serve --port 8765 --interval 5 --open
```

A sampler takes a quick snapshot every `--interval` seconds (default 10, about 2 s of work on 27k
entries) and the page updates over Server-Sent Events: health score, temp entry count, free disk,
orphan groups, fastest changing families over the last 10 minutes (change and per hour), health
parts, orphan processes and recent events. `/report` serves the HTML report (`/report?analyze=1` adds
the treemap and age histogram, about 30 s, cached for 60 s).

| Path | Content |
|---|---|
| `/` | live page |
| `/api/status` | the same data as JSON |
| `/stream` | SSE, one JSON status per new sample |
| `/report`, `/report?analyze=1` | HTML report |
| `/healthz` | `ok` |

Safety: read-only (only GET and HEAD, everything else is 405). Binds to `127.0.0.1` and rejects any
`Host` header that is not loopback, which stops DNS-rebinding reads from other web pages. There is
no login, so binding to another address (`--host 0.0.0.0`) exposes your temp file names and process
list to that network; you also need `--allow-host <name>` for the name clients use. The server
does not save snapshots or act on policy: run `yuma watch` for history and cleaning.

**Port 6666 is on the browser block list** (IRC ports 6665-6669). Chrome, Edge and Firefox refuse to
open it (`ERR_UNSAFE_PORT`), so `http://localhost:6666/` works with `curl` but not in a browser. Pick
another port for browser use.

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
| `report [--out f] [--days N] [--min-age-days N] [--no-analyze] [--open]` | HTML report |
| `serve [--port N] [--host H] [--interval S] [--allow-host X] [--open]` | Live HTTP monitor, default port 6666 |
| `health` | Health score |
| `locked [--limit N]` | Locked files and their owners |
| `reap --execute --clean` | Kill orphans, quarantine what they held |
| `scan --json [--no-record]` | JSON scan, saved to history |

## Limits

- Toast notifications use PowerShell and are best effort; a failure never stops a run.
- Family grouping cannot detect random names made only of lowercase letters.
- Full snapshots walk every file and can take minutes on very large temp folders, which is why
  they run hourly and quick snapshots run every tick.
