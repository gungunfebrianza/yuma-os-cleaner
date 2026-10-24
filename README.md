# yuma

Safe Windows temp cleaner and performance optimizer. Dry-run by default, never follows
junctions or symlinks, can move files to a quarantine folder instead of deleting.

## Install

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
```

This also installs a `yuma` command inside the venv.

## Running it (pick the line for your shell)

The venv path is written differently per shell. A backslash path in Git Bash / bash is
eaten as an escape (`.venvScriptspython.exe: command not found`).

| Shell | Command |
|---|---|
| PowerShell | `.venv\Scripts\yuma.exe scan` |
| cmd | `.venv\Scripts\yuma.exe scan` |
| Git Bash / bash | `.venv/Scripts/yuma.exe scan` |
| Any shell, no console script | `python -m yuma scan` (with the venv's python) |

Forward slashes work in every shell on Windows, so `.venv/Scripts/python.exe -m yuma ...`
is the portable form. Activating the venv first (`.venv\Scripts\Activate.ps1`, or
`source .venv/Scripts/activate` in Git Bash) lets you type just `yuma ...`.

Examples below use `yuma`.

## Commands

```
yuma scan                       dry-run: what would go, biggest subfolders, resolved roots
yuma clean                      dry-run (same as scan, table form)
yuma clean --execute            preview + confirm, then delete
yuma clean --execute --yes      no prompt
yuma clean --execute --quarantine   move to holding folder (undo-able)
yuma restore                    list quarantine runs
yuma restore <run-id>           put a run back (never overwrites existing files)
yuma purge                      permanently delete quarantined files (frees the space)
yuma stats                      space freed, from the audit log
yuma scratch [--min-age-days 3] [--execute]   Claude Code session scratch: remove whole idle sessions
yuma caches [--only npm,uv] [--execute]       npm, pip, uv, pnpm, yarn caches, cleared by each tool's own command
yuma hibernate [off|reduced|full]             hiberfil.sys size and Fast Startup; switch through powercfg (one UAC prompt)
yuma optimize                   read-only startup items and services (see `yuma startup` below)
yuma mem [--top N] [--watch S]  who eats your RAM: apps by exe, browser tab/extension split, svchost services,
                                startup apps holding RAM, leaks, spikes, kernel growth, commit charge
yuma mem --free chrome.exe      preview closing every process of an app; add --execute to do it (never system apps)
```

### Useful options

| Option | Effect |
|---|---|
| `--min-age-days N` | only touch files older than N days (default 7) |
| `--exclude GLOB` | skip matches; repeatable. `hnsw_repro_*` matches any folder/file name; a pattern with a backslash (`sub\deep`) matches the path under the scan root |
| `--top N` (scan) | show the N biggest subfolders (0 = off) |
| `--quarantine`, `--keep-days N` | quarantine instead of delete; old runs purged after N days (default 14) |
| `--prune / --no-prune` | remove folders left empty after cleaning (default on; only folders already older than the age cutoff) |
| `--workers N` | parallel delete threads (default 8) |

Persistent excludes: one glob per line in `%LOCALAPPDATA%\yuma\exclude.txt` (`#` comments ok).
`claude` (Claude Code session scratch in `%TEMP%`) is always excluded from `clean`; `yuma scratch` handles it.

### Claude Code scratch and package caches

Neither is part of `scan`/`clean`, and both can be the biggest thing on the disk.

`yuma scratch` looks at `%TEMP%\claude\<project>\<session-id>`. A session counts as idle when nothing
in it was written for `--min-age-days` (default 3); idle sessions are removed whole, active ones are never
touched, and folders that are not sessions (`bundled-skills`, `bash-edit-diff`) are left alone. The per-file
age filter still applies, so a session revived after the scan keeps its new files. `--quarantine` works as
in `clean`.

`yuma caches` shows the size of each package-manager cache and, with `--execute`, runs the tool's own
command (`npm cache clean --force`, `pip cache purge`, `uv cache clean`, `pnpm store prune`,
`yarn cache clean`). Files are never deleted directly: the tools keep indexes and links into these folders.
Freed space is the folder's size before minus after, so other programs writing to the disk meanwhile do not
skew it. A tool that is not installed is skipped. Let running installs finish first.

`yuma hibernate` shows whether hibernation and Fast Startup are on and how big `C:\hiberfil.sys` is (Windows
sizes it at about 40% of RAM, 20% with the `reduced` type), with the size each choice would leave:

| Mode | hiberfil.sys | You keep |
|---|---|---|
| `off` | gone | nothing: no Hibernate, no Fast Startup (every boot is a cold boot) |
| `reduced` | about half | Fast Startup; Hibernate leaves the power menu |
| `full` | Windows default | Hibernate and Fast Startup |

The file is never deleted directly: yuma runs `powercfg /hibernate ...`, through one UAC prompt when it is not
elevated, then measures the file again. The output names the command that undoes it.

## Startup apps

Finds everything that starts by itself and lets you turn it off or on. Nothing is deleted:
turning an entry off is undo-able, and `yuma startup undo` puts it back.

```
yuma startup list [--only suspicious|dead|optional|disabled] [--source run|task|service|folder|uwp] [--json] [--fast]
yuma startup disable <name|key>... [--dry-run] [--force]     protected entries need --force
yuma startup enable  <name|key>...
yuma startup undo [N]           revert the last N changes (services get their original start type back)
yuma startup log                every change, with before/after
yuma startup suggest [--apply]  broken, suspicious, never-used, heavy or optional entries
yuma startup profile list|save|apply|delete <name>    built in: minimal, gaming, work
yuma serve --allow-changes      dashboard at /startup with toggles, bulk actions, profiles, undo
(the live page at / also shows RAM; with --allow-changes it can close apps, with --notify it toasts RAM alerts;
 RAM history feeds the report's "RAM by hour of day" and the health score's memory part)
```

Scanned: Run and RunOnce (user, machine, 32-bit), Startup folders (shortcut targets resolved), scheduled
tasks with logon or boot triggers, auto-start third-party services, packaged-app startup tasks, and
persistence spots that are only shown and flagged: Winlogon Shell/Userinit, IFEO debuggers, AppInit_DLLs,
Active Setup.

How a toggle works: Run entries and Startup-folder items use the same `StartupApproved` flag as Task
Manager's Startup tab, so both agree. Tasks use Enable/Disable-ScheduledTask. Services are set to disabled
and their original start type is kept in the change log. Machine-wide entries need an elevated shell; without
it they are listed but locked, never half changed.

What each row tells you: publisher and signature (Authenticode), a keep/optional verdict from a built-in
knowledge base (extend it in `%LOCALAPPDATA%\yuma\startup_kb.json`), estimated boot impact, broken targets,
duplicates, and "runs but never showed a window for N days" once yuma has watched long enough. Impact comes
from the Windows boot diagnostics log when it is readable (often needs admin), otherwise from what the running
process costs. Treat it as a guide, not a measurement.

Suspicious flags: unsigned program in a user-writable folder, invalid signature, script or download-and-run
command lines, modified Winlogon values, IFEO debuggers.

`yuma watch` alerts (toast and `yuma events`) when a new startup entry appears; the first scan only records a
baseline. The startup cost (apps, estimated delay, flagged entries) is one part of the health score. Policy keys:
`startup_alerts`, `startup_unused_days`.

The dashboard is read-only unless started with `--allow-changes`. Writes need a per-run token, a JSON content
type and a matching Origin, and the web page can never override a protected entry.

### Boot timing: did turning things off help?

```
yuma startup probe install     # once: a per-user logon task times every sign-in (no admin needed)
yuma startup boots             # recorded boots: settle time, apps on
yuma startup effect            # before/after verdict for each batch of changes
yuma startup probe remove
```

The probe starts 20 seconds after sign-in, waits until CPU and disk go quiet and stay quiet for 15 seconds, and
records that settle time plus the CPU seconds and disk traffic of every startup program in the meantime. Where
Windows logged its own boot diagnostics (event 100) those figures are used instead. `effect` compares the median
of up to 5 boots before a batch of changes with up to 5 after it, and says "no clear change" when the difference is
inside the normal run-to-run spread, so one lucky boot is never called a win. Impact values labelled `measured` or
`boot log` in the dashboard come from these numbers; `~` marks a guess. `yuma watch` and `yuma serve` also time the
current boot if they were started within two minutes of sign-in.

## Proactive mode

yuma can watch temp on its own, find who is leaking, and act only where you allow it.
State lives in `%LOCALAPPDATA%\yuma\` (`yuma.db` history, `policy.toml`, `PAUSE` kill switch).

```
yuma policy --init              write a starter policy.toml (edit it, nothing acts without a rule)
yuma snapshot [--quick]         temp grouped by family: webscout-crv-tab-profile-#, wl-browser-<rnd>, <guid>.tmp
yuma watch --once --dry-run     one tick, log decisions, change nothing
yuma watch --install            Task Scheduler: every N minutes + at logon (--uninstall removes)
yuma watch --now                manual trigger: act regardless of idle / min-gain
yuma why <family> [--prompt]    when it started, per-day rate, holding processes; --prompt prints a fix prompt for the owning repo
yuma reap [--execute]           processes still holding temp dirs after their parent died
yuma run --app X --quota-gb 2 -- cmd   run a command with a private, size-capped TEMP, deleted on exit
yuma forecast                   days until the disk is full, from history
yuma digest [--days 7] [--html f]      freed, leaked, top offenders, fixed vs regressed
yuma events                     alerts and every automatic decision, dry-run ones marked
yuma pause / yuma resume        kill switch for all automatic actions
```

What a tick does: snapshot (quick each tick, full hourly), alerts (temp size, low disk, growth rate,
new family, spike against baseline, 6h cooldown per alert), orphan processes, then policy actions,
then (hourly) idle Claude Code sessions and package caches: `scratch_mode` and `caches_mode` in `policy.toml`,
both `suggest` by default. Cache clears wait for the user to be idle, even when the disk is low. On a low disk it
also suggests `yuma hibernate` when `hiberfil.sys` exists (`hibernate_alerts`); it never changes that setting itself.

Policy levels per rule, lowest first: `observe`, `suggest` (toast only), `quarantine`, `delete`.
Unmatched names are observe. Guards on every automatic action:

- PAUSE file stops all kills, quarantines and deletes; observation and alerts continue.
- quarantine/delete run only when the user is idle, disk is low (emergency: age cutoff drops),
  at logon, or forced with `--now`; otherwise they degrade to suggestions.
- a clean is skipped when it would free less than `min_gain_mb`.
- entries held by a live process are never touched.
- only files older than the rule's `age_days` move; hard cap `max_gb_per_run` per run.
- orphan reaper: parent must be dead (PID reuse checked), group older than the grace period,
  CPU idle, and the family must have a rule with `reap = "auto"`; `suggest` only alerts.
- every automatic decision goes to the event log; quarantine keeps the way back.

Full reference: [docs/proactive.md](docs/proactive.md).

Not included: hooks for "before build/backup". Call `yuma watch --once --now` from those scripts.

## What the clean report tells you

- **Confirm prompt** runs a dry-run first and asks with real numbers:
  `Permanently delete 251,204 files (17.8 GB) older than 7 days?` (skipped by `--yes`).
- **Locked**: files in use by another process. The biggest ones are listed with path,
  size, and reason (`in use by another process` / `access denied`). Read-only files are
  not locked: yuma clears the flag and removes them.
- **Vanished**: listed by the scan, deleted by something else before yuma got to them.
- **Not freed** line: `eligible - freed` split into locked / vanished / errors, so a scan
  estimate that differs from what a clean freed is always explained.

## Safety model

- Only paths from the target registry are walked; junctions/symlinks are skipped, not followed.
- Quarantine writes its manifest before moving each file, so a crash cannot lose the way back.
- Every real delete is logged to `%LOCALAPPDATA%\yuma\logs\audit.jsonl`.

## Tests

```powershell
.venv\Scripts\python.exe -m pip install pytest
.venv\Scripts\python.exe -m pytest tests -q
```

Tests only use temporary folders (state dir is redirected per test).
