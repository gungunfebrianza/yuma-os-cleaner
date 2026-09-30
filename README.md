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
yuma optimize                   read-only startup items and services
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
`claude` (Claude Code session scratch in `%TEMP%`) is always excluded.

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
new family, spike against baseline, 6h cooldown per alert), orphan processes, then policy actions.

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
