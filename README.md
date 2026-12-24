# yuma

Safe temp cleaner and performance optimizer for Windows, macOS and Linux. Dry-run by default, never
follows junctions or symlinks, can move files to a quarantine folder instead of deleting.

## Install

Windows:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
```

macOS and Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/yuma scan
```

This also installs a `yuma` command inside the venv.

### As an app (icon in Spotlight, the Start menu, the app launcher)

```
yuma app install          # macOS: ~/Applications/Yuma.app · Windows: Start menu (--desktop: also the desktop)
                          # Linux: ~/.local/share/applications/yuma.desktop
yuma app uninstall        # removes exactly that
```

Search for "Yuma" and open it: the dashboard (`yuma serve`) opens in your browser. If it is not running yet it is
started in the background on the first free port from 8766, read-only (`yuma app install --allow-changes` for a
dashboard that may close apps and toggle startup entries), and stops by itself 30 minutes after the last page
closes (`yuma serve --idle-exit 30`). No admin rights: every file goes into your own folders. The launcher runs
the Python of the environment you installed from: run `yuma app install` again after moving or recreating it.
The icon is drawn by `tools/make_icon.py` (pure Python, writes `yuma/assets/yuma.png`, `.ico` and `.icns`).

## Windows, macOS and Linux

One codebase, the same commands and target names on all three. What differs:

| | Windows | macOS | Linux |
|---|---|---|---|
| `temp` target | `%TEMP%`, `%TMP%`, `%WINDIR%\Temp` | `$TMPDIR` (macOS cleans the shared `/private/tmp` itself) | `$TMPDIR`, else `/tmp`; only your own files (other users' are left alone) |
| Other targets | browser caches, thumbnails, Windows Update, system logs | browser caches, Xcode `DerivedData` (`xcode`), `~/Library/Logs` (`logs`) | browser caches in `~/.cache`, thumbnails, `~/.local/state/*/log(s)` |
| `caches` | npm, pip, uv, pnpm, yarn, go, conda, poetry, Docker build cache, dangling Podman images | the same, plus Homebrew (`brew cleanup`) and unavailable iOS simulators | the same as Windows (`$XDG_CACHE_HOME` aware) |
| GPU / ML (off by default) | `cuda_cache` | - | `cuda_cache` (`~/.nv/ComputeCache`), `triton_cache` (`~/.triton/cache`) |
| yuma's own state | `%LOCALAPPDATA%\yuma` | `~/Library/Application Support/yuma` | `$XDG_DATA_HOME/yuma` (`~/.local/share/yuma`) |
| `watch --install` | two Task Scheduler jobs | one launchd agent, `~/Library/LaunchAgents/local.yuma.watch.plist` | a systemd user timer, `~/.config/systemd/user/yuma-watch.timer` |
| "in use" check | Restart Manager | `libproc` in-process (open files, memory-mapped files, working directories; `lsof` if it cannot load, or with `YUMA_OWNERS=lsof`); an open file is never deleted | `/proc` (open files, memory-mapped files and working directories; an open file is never deleted, though Linux would allow it) |
| Folder listing | `FindFirstFile` (through `os.scandir`) | `getattrlistbulk`: names and attributes of many entries per call, about 2x faster than `scandir` + `lstat` (`YUMA_MAC_BULK=0` turns it off) | `os.scandir` |
| Hidden space (`yuma space`) | Recycle Bin, page and hibernation files | purgeable space, local Time Machine snapshots, Trash, sleep image | Trash, the system journal |
| Idle detection | last input | `ioreg` | GNOME's idle monitor, else `xprintidle`; none on a server (automatic cleaning then waits for a manual, logon or emergency trigger) |
| Notifications | toast | Notification Center | `notify-send` |
| Admin | elevated (UAC) | root (`sudo`) | root (`sudo`) |
| Orphan processes (`reap`) | found when the parent is gone | not reported: macOS hands orphans to launchd, the same parent as apps started from the Dock, so they cannot be told apart safely | rarely reported, for the same reason: orphans are re-parented to init or the session's `systemd --user`. `reap --include-reparented` (or `reap_reparented = true` in the policy) lists those groups too, marked; `watch` only ever suggests them, never kills |

`yuma` with no command shows a home screen: free space with its trend, and the next three things worth doing,
each with its command and what it should give back (see [Everyday use](#everyday-use)).

Windows only (hidden from `--help` elsewhere, and they say so if called): `startup`, `optimize`,
`hibernate`, `pagefile`, `relocate`. `recent` uses the NTFS change journal on Windows, the FSEvents
history on macOS (once yuma has a bookmark from before the window), and a folder walk otherwise. `status` lists `/` and the volumes under `/Volumes` on
macOS, `/` and the other disk-backed mounts on Linux.

Threads: folder walks and deletes run on one thread on all three systems. With the file cache warm
the work is bound by Python itself, and extra threads made walks 2-5x and deletes 1.2-3x slower in
measurements on Linux, macOS and Windows. With the cache cold it holds too (DGX Spark, NVMe, 50k
files: walk 204 ms on 1 thread vs 600 ms on 8, delete 242 vs 747 ms). Set `YUMA_IO_THREADS=8` to force parallel walks (say,
for a temp folder on a slow network share or a spinning disk). `bench/bench_io.py` measures this on your machine
(`--check` fails when the default is over 2x the fastest option, `--cold` drops the file cache
first, as root); CI runs it on all three systems. `--mac-bulk` compares the macOS `getattrlistbulk` listing with
`os.scandir` + `lstat` (100 folders x 500 files on an M-series Mac: 245 ms vs 525 ms).

### GPU machines (NVIDIA DGX Spark and similar)

Tested on a DGX Spark (Ubuntu 24.04, aarch64, GB10). `status` and `caches` also show the
downloaded-model stores (Hugging Face `~/.cache/huggingface/hub` or `$HF_HOME/hub`, PyTorch hub,
Ollama) so the space is accounted for, but yuma never clears them: use `hf cache delete` or
`ollama rm`. The compiled-kernel caches are targets you pick by name, rebuilt on the next run:

```bash
yuma clean --target cuda_cache,triton_cache --min-age-days 30 --execute --quarantine
```

A kernel a running job has open or mapped is in use and stays. `mem` reports the GB10's unified
memory as RAM.

## Running it on Windows (pick the line for your shell)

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
yuma                            home screen: free space, trend, the next three things to do (--brief / --json too)
yuma scan                       dry-run: what would go, biggest subfolders, resolved roots
yuma clean                      dry-run (same as scan, table form)
yuma clean --execute            preview + confirm, then delete
yuma clean --execute --yes      no prompt
yuma clean --execute --quarantine   move to holding folder (undo-able)
yuma restore                    list quarantine runs
yuma restore <run-id>           put a run back (never overwrites existing files)
yuma purge                      permanently delete quarantined files (frees the space)
yuma stats                      space freed, from the audit log
yuma status                     one line per area: free space and trend, temp, sessions, caches, system files
yuma rescue [--execute]         free the system drive now: one plan, one confirmation, what stays and why
yuma rescue --execute --plan last   do exactly the plan the last `yuma rescue` showed, without measuring again
yuma rescue -i                  pick which steps run, with a running total against --goal
yuma space                      space the system holds: purgeable, local Time Machine snapshots, Trash, journal
yuma trash [--empty]            Trash / Recycle Bin size; --empty empties it the system's own way
yuma downloads [--execute]      old installers and disk images in Downloads, marking those already installed
yuma projects --path ~/code     node_modules and virtualenvs of projects untouched for 60 days, by size x idle
yuma dupes --path DIR           identical big files (hard links and APFS clones not counted), report only
yuma budget add DIR 5G          a space budget: `watch` alerts when DIR is over and names what grew
yuma diff [--since 24h]         what changed in temp since then: new families, growth, what got cleaned
yuma hooks claude --install     Claude Code: quarantine a session's scratch when it ends; --statusline too
yuma app install                Yuma with its icon in Spotlight / the Start menu / the app launcher
yuma stale [--idle-hours 6] [--execute]       temp folders nobody wrote to for N hours, removed whole
yuma builds [--path DIR] [--execute]          rebuildable output (Cargo target, .next, ...) and big task outputs
yuma recent [--drive D:] [--hours 24]         what was written on a drive lately: new files vs changed ones
yuma relocate [--to D:\x --execute | --undo]  point TEMP, CARGO_TARGET_DIR and caches at another drive
yuma pagefile                   page file size, use since boot, what a smaller one would give back
yuma scratch [--min-age-days 3 | --min-idle-hours H] [--project P] [--session ID] [--execute]
                                Claude Code session scratch: remove whole idle sessions, never one in use
yuma caches [--only npm,uv] [--execute]       npm, pip, uv, pnpm, yarn, go, conda, poetry, docker... caches, cleared by each tool's own command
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
| `--workers N` | parallel delete threads (default 8, but see Threads: one unless `YUMA_IO_THREADS` is set) |
| `--all-users` | Linux/macOS as root: also other users' files in a shared `/tmp` (default: only your own) |

Persistent excludes: one glob per line in `%LOCALAPPDATA%\yuma\exclude.txt` (`#` comments ok).
`claude` (Claude Code session scratch in `%TEMP%`) is always excluded from `clean`; `yuma scratch` handles it.

### Claude Code scratch and package caches

Neither is part of `scan`/`clean`, and both can be the biggest thing on the disk.

`yuma scratch` looks at `%TEMP%\claude\<project>\<session-id>` and lists one row per session: size, last
write, state, and its biggest part (`scratchpad\p51 9.1 GB`, `tasks\b7e6.output 5.0 GB`). A session is
**in use** while a process has one of its newest files open (Restart Manager) or runs with its working
directory or an argument inside it (`tail -f ...\tasks\x.output`, Git Bash `/c/...` paths included); such a
session is never removed. Otherwise it is idle once nothing was written for `--min-age-days` (default 3) or
`--min-idle-hours`, counting its transcript `~\.claude\projects\<project>\<session>.jsonl` too, which every
conversation turn updates. Narrow with `--project amso` (name or glob), `--session <id prefix>`,
`--exclude-session <id prefix>`. Idle sessions are removed whole; folders that are not sessions
(`bundled-skills`, `bash-edit-diff`) are left alone. The per-file age filter still applies, so a session
revived after the scan keeps its new files. `--quarantine` works as in `clean`.

`yuma caches` shows the size of each package-manager cache and, with `--execute`, runs the tool's own
command (`npm cache clean --force`, `pip cache purge`, `uv cache clean`, `pnpm store prune`,
`yarn cache clean`, `go clean -cache`, `conda clean --all --yes`, `poetry cache clear --all PyPI`,
`docker builder prune --force` (Docker Desktop, OrbStack, Colima: build cache only, never images, containers or
volumes), `podman image prune --force` (dangling images only), and on macOS `brew cleanup` and
`xcrun simctl delete unavailable`). Files are never deleted directly: the tools keep indexes and links into these folders.
Stores no tool empties safely are measured and explained, never cleared: Gradle (`~/.gradle/caches`), Maven
(`~/.m2/repository`), the Cargo registry and, on macOS, Xcode Archives (they hold the dSYMs that symbolicate crash
reports). On macOS the targets `xcode_device_support` (debug symbols copied per device and OS version) and
`simulator_caches` are off by default and cleaned by name, like `xcode`.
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

### When the disk is full: status, rescue, and finding the source

`yuma status` answers "where did my space go" in one call: free space per drive with a sparkline of the last
days and a "full in ~N days" forecast (`status` records a point at most every 30 minutes, and `watch` snapshots add
theirs, so the trend exists without `watch`), temp with what is idle, sessions in use vs idle, caches, dev stores,
`pagefile.sys`/`hiberfil.sys`, and how much `yuma rescue` would free.

It is quick on a big temp folder: idle top-level folders whose tree did not change since they were last measured
(every sub-folder still has the same inode, mtime and ctime) are sized from a folder cache instead of walked again,
and the line says how many were. Only folders already idle for an hour are remembered, an answer expires after 6
hours, and nothing that deletes trusts it: every clean walks and checks each file itself. `--fresh` measures
everything again; `YUMA_FOLDER_CACHE=0` turns the cache off. On a Mac with 11,000 temp folders `status` went from
52 s (most of it 99 `lsof` runs, now one libproc pass) to 10 s, then 1.6 s with the cache warm.

`yuma rescue` runs the safe steps in order, from one plan and one confirmation:

| Step | What goes | Kept |
|---|---|---|
| `stale` | top-level temp folders with nothing written for `--idle-hours` (6) | folders in use or recent |
| `temp` | other temp files older than `--min-age-days` (1) | newer files |
| `scratch` | Claude Code sessions idle `--idle-hours` | sessions in use or recent |
| `builds` | rebuildable output and big task outputs, idle 30 min | anything in use |
| `caches` | npm, pip, uv, pnpm, yarn caches through their own commands | |

Leave a step out with `--skip caches,builds`. The plan ends with what stays and why: the sessions in use with
the process using each, recent big temp folders, and a big page or hibernation file with the command that
shows it.

- **Saved plans.** A plan run saves what it chose and prints its id. `yuma rescue --execute --plan <id>` (or
  `--plan last`) does exactly that plan within an hour, without measuring temp, sessions, builds and caches
  again: what an agent shown the plan agreed to, not a new plan that may differ. Folders and sessions are asked
  again whether a process uses them, every file is checked again as it is removed, and a plan is used once.
- **Pick steps.** `yuma rescue -i` numbers the steps; type `1,3` or `2-4` and see the total against `--goal`.
- **Why it is safe.** `--explain` says which checks each step passes.
- **Trash.** `--trash` adds emptying the Trash / Recycle Bin as a step. It is never undo-able, so it is opt-in.
- **Receipt.** Every command that frees space ends with one: free space before and after with a bar, what each
  step freed, what stayed and why, the undo command, and what yuma has freed so far.
- **Before a heavy command.** `yuma run --ensure-free 20G -- cargo build` runs `rescue --goal` for the
  difference when the drive of the current folder is short, then the command (`--strict`: not when the space could
  not be freed; `--no-private-temp`: keep the normal TEMP).

Each step also stands alone:

- `yuma stale`: test runs and tools leave folders (`r42full`, `pubconc_repro_*`) that are done within hours but
  stay younger than `clean`'s 7-day cutoff for a week. A folder with nothing written for `--idle-hours` that no
  process uses goes whole. Repeats are grouped by family.
- `yuma builds [--path D:\code]`: folders their tools rebuild (any `CACHEDIR.TAG` folder such as Cargo's
  `target`, `.next`, `node_modules\.cache`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`) and
  Claude Code `tasks\*.output` files from `--task-mb` (50) up. Searched in temp and every session, live ones
  included (a build folder can go while its session continues), plus any `--path`. Skipped while written in the
  last `--idle-minutes` (30) or in use.
- `yuma recent --drive D: --hours 18`: what was written lately, by folder. A file created in the window is
  **new** (its size is growth); one that only changed is listed at its size, which is not growth (a 1 GB
  database that got one row). `pagefile.sys`, `hiberfil.sys` and `swapfile.sys` are labelled, since Windows
  touches them at every boot. Elevated, it reads the NTFS change journal in seconds; unelevated it walks the
  drive in parallel. On macOS it replays the FSEvents history: the folders written to since then, each listed
  one level deep (5 s instead of a 151 s walk of a 1 TB disk). The replay starts from an event id, and macOS
  cannot look one up by time on APFS, so yuma bookmarks the current id (with the time) at each `status`,
  `recent` and `watch` tick; a window older than the first bookmark is walked instead. Files changed only
  through memory mapping (a VM disk image such as `Docker.raw`) raise no FSEvents: `--method walk` sees them.
- `yuma relocate`: shows where TEMP/TMP, `CARGO_TARGET_DIR` and the npm/pip/uv/yarn caches point, and with
  `--to D:\yuma-redirect --execute` sets them as user variables on another drive. Only programs started
  afterwards see them; nothing is moved. The first value of each variable is saved and `--undo` puts it back.
  `--to` is required to apply: a USB disk can report as a fixed drive, and an unplugged one breaks temp for
  every program. `yuma run --base D:\sandbox -- cmd` gives one command a private temp folder there instead.
- `yuma pagefile`: the page file per drive, in use now and peak since boot, whether Windows manages it, and the
  size a custom setting could have (twice the peak, at least 4 GB). It only shows the steps: too small a page
  file crashes programs when memory runs out.

### More places space hides

- `yuma space`: what the system holds on its own. On macOS: purgeable space (Finder's "available" minus what `df`
  counts as free), local Time Machine snapshots (with `tmutil thinlocalsnapshots / 999999999999 4`, which asks
  macOS to free them now), the Trash, the sleep image. On Windows: the Recycle Bin, page and hibernation files. On
  Linux: the Trash and the system journal. Read-only.
- `yuma trash [--empty]`: Windows empties every drive's Recycle Bin (`SHEmptyRecycleBinW`), macOS asks Finder (the
  terminal needs permission to control Finder; `~/.Trash` is only readable with Full Disk Access, so its size can
  say "unknown"), Linux removes `~/.local/share/Trash/files` and `info` through the cleaner.
- `yuma downloads`: installers (`.dmg .pkg .msi .exe .deb .rpm .AppImage`...) and disk images in Downloads older
  than 30 days, marking the ones whose app is installed ("Slack-4.41.dmg: Slack.app"). `--kind archive` adds zips,
  which are as often someone's documents. `--execute` moves them to the quarantine; `--delete` deletes.
- `yuma projects --path ~/code`: whole `node_modules` and virtualenvs of projects untouched for `--idle-days` (60),
  where untouched means the git index and HEAD and the project's own top-level files, not the dependency folder.
  Ranked by size x days idle; each comes back with its reinstall.
- `yuma dupes --path DIR`: identical files of `--min-mb` (50) and up, grouped by size, then the first and last
  64 KB, then a full hash. Hard links are one file; on APFS, copies that are already clones (same clone id) are not
  counted. Report only; on a Mac it notes that `cp -c` turns a copy into a clone.
- `yuma budget add ~/Library/Caches/com.foo 5G`: `watch` checks every budget on its full ticks and alerts when one
  is over, naming the sub-folders that grew since the last check. `yuma budget check` measures now.
- `yuma diff --since 24h`: two full snapshots side by side: new families, the biggest growth, what shrank.

## Everyday use

- `yuma` alone: free space and its trend per drive (APFS volumes sharing one container are shown once), then the
  next three things worth doing, each with its command and gain: a rescue with what the last `status` measured,
  a quarantine to purge, a drive that fills within 30 days, setting up `watch`. It measures nothing big and
  answers in a fraction of a second.
- Progress spinners give an ETA from the previous run of the same target ("~40s left").
- Shell completion: `yuma --install-completion` once, then Tab completes target names, quarantine run ids,
  Claude Code sessions and projects, families (`yuma why`), cache names, saved plans and startup entries from the
  live system.
- `--brief` and `--json` runs never import the terminal UI library: yuma starts in about 0.1 s for scripts,
  agents and completion.

## Claude Code

`yuma hooks claude --install` adds a `SessionEnd` hook to `~/.claude/settings.json` (`$CLAUDE_CONFIG_DIR` when
set; the old file is kept as `settings.json.yuma.bak`, and a file that does not parse is left alone): when a session ends, `yuma hook session-end` reads the session
id from the hook's input and moves that session's scratch folder to the quarantine (`--mode delete` deletes it). A
session some process still uses stays. `--statusline` also sets the status line, only when none is set, to
`python -m yuma.statusline`, which prints one line ("disk 196.7 GB free, -2.1 GB/day · 10.5 GB reclaimable") in
about 70 ms without walking anything. `--uninstall` removes exactly what was added.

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
It stays small on its own: history older than 7 days thins to one snapshot per 6 hours and is dropped after 90,
the database gives freed space back to the disk, and the `watch.log` the Linux/macOS job writes rotates at 1 MB
(one old copy, `watch.log.1`). Package-cache sizes in `status`, `rescue` and `watch` are reused for up to an hour;
`yuma caches` always measures afresh, and a cache is measured again right before it is cleared.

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
both `suggest` by default. Full snapshots count each Claude Code session as a family
(`claude:<project>/<id>`), so the rate and new-family alerts name a session that grows by gigabytes. When free
space falls faster than `disk_drop_gb_per_day` (20) the `disk-drop` alert says which families grew most. On a
low disk a session counts as idle after `scratch_emergency_idle_hours` (2) instead of days; a session in use is
never touched. Cache clears wait for the user to be idle, even when the disk is low. On a low disk it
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

Quieter, cheaper ticks:

- `adaptive_ticks` (on): after a quiet scheduled tick (no alert, no action, no orphan, free space and temp entries
  steady) the next one waits twice as long, up to `adaptive_max_factor` (4) times the interval. Anything happening
  resets it, and a low disk always runs at once. A skipped tick costs a Python start and one database read.
- `battery_saver` (on): on battery or in macOS Low Power Mode a tick takes a quick snapshot and leaves the full
  snapshot and the extras (stale, scratch, builds, caches) for when power is back. Alerts and the low-disk
  emergency still run.
- `purge_warn_hours` (24): a day before a quarantine run is purged for good, one notification says so, with the
  `yuma restore` command.
- Budgets (`yuma budget add`) are checked on full ticks; an over-budget folder is an alert like any other.
- A notification that names a quarantine run has a **Restore** button on Windows (a `yuma://restore/<run>` link,
  registered for your user by `watch --install` and removed by `--uninstall`) and on Linux (a `notify-send`
  action). macOS script notifications cannot have buttons, so there the command is in the text.

Full reference: [docs/proactive.md](docs/proactive.md).

Before a build or a backup: `yuma run --ensure-free 20G -- <command>` frees space first when it is short, or call
`yuma watch --once --now` from the script.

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

- Only paths from the target registry are walked; junctions/symlinks are skipped, not followed. A
  target root that is itself a link is followed only for a bare temp variable (`%TEMP%`, `$TMPDIR`),
  never for a single folder (stale, scratch, reap, policy) or a glob match.
- Nothing is deleted unless it is still the file the scan saw, in the folder the scan saw: the
  file's identity is checked, and on macOS/Linux it is removed relative to its folder, held open
  without following links. A folder swapped for a junction or symlink while the prompt waited makes
  its files "locked", not deleted somewhere else; so is a file whose inode number was reused (its
  ctime is compared too). On Windows each file is opened without following links, its real folder
  is read from that handle, and the same handle deletes it. Empty folders are pruned the same way:
  only the folder the scan saw, through its parent held open.
- A preview too big to keep in memory (over a million files) makes `--execute` scan again with the
  same cutoff, and the report says so.
- Quarantine only renames, never copies: a file on another drive goes to `.yuma-quarantine` on
  that drive, or stays put if no folder there is writable. Restore never overwrites and refuses a
  folder that has become a link.
- Quarantine writes its manifest before moving each file, so a crash cannot lose the way back.
- `serve --allow-changes` only binds to loopback; a `localhost` Host header from another machine
  is refused.
- The dashboard's `/api/status` and `/report` carry an ETag (a repeat request gets `304 Not Modified`), and the
  live stream sends a few bytes instead of the whole status when a sample changed nothing. The page has a "Why
  automatic actions are safe" panel listing these guards.
- On macOS and Linux a file some process has open or maps into memory is never deleted, though both systems
  would allow it: the delete step checks an index built from libproc (macOS) or /proc (Linux). If that index
  cannot be built, every file counts as possibly in use and stays (and no empty folder is pruned). An empty
  folder that is some process's working directory is not pruned either. Whole folders are protected one level
  up: `stale`, `scratch`, `builds`, `projects` and `downloads` skip a folder some process uses (working
  directory, an argument, an open file among its newest), and `clean` only removes old files.
- The Claude Code `SessionEnd` hook leaves a session alone when another process still names its id on the
  command line (the same session resumed in a second terminal).
- Sizes are what a file holds on disk: a sparse or compressed file (a VM disk image such as `Docker.raw`) counts
  its allocated blocks on macOS and Linux, as NTFS sparse and compressed files already did on Windows.
- The folder cache sizes idle temp folders for `status` and for a rescue plan. A saved plan is executed only
  after each of its folders, sessions and build outputs is asked again whether a process uses it and whether it
  (or its newest files, or a session's transcript) was written since the plan; `--skip` given at execute time
  still applies, and the Trash is only emptied when `--trash` is given again. Each file is checked once more as
  it is removed.
- A corrupt `relocate.json` or startup profile file stops yuma (its `.bak` is used when it parses)
  instead of being read as empty and overwritten.
- Every real delete is logged: `%LOCALAPPDATA%\yuma\logs\audit.jsonl` (macOS:
  `~/Library/Application Support/yuma/logs/audit.jsonl`) gets one summary line per target per run
  (files, bytes, biggest folders) and `logs\runs\<run>.jsonl.gz` the per-file list, kept 30 days. The
  summary file rotates at 20 MB. An older one-line-per-file log is compacted into daily summaries on first
  use, with the original archived gzipped under `logs\runs`.

## For agents and scripts

- `--json` (one JSON object, `{"ok": true, "summary": ..., ...}`) or `--brief` (one summary line) anywhere on
  the command line, or `YUMA_OUTPUT=json|brief`. Supported by `status rescue scan clean scratch stale builds
  caches recent relocate pagefile hibernate forecast stats purge home space trash downloads projects budget diff
  dupes hooks`; other commands say so on stderr and print
  their normal output. `startup` keeps its own `--json`.
- Outside a terminal (a pipe, an agent's shell) tables are 200 columns wide instead of wrapping at 80.
- A command that would ask stops at once with exit code 2 and `needs --yes ...` when nobody can answer
  (stdin is NUL or closed, or `--json`/`--brief`). Piped answers (`echo y | yuma ...`) still work.
- Start with `yuma --brief` (home: free space and the next step) or `yuma status --brief`;
  [docs/AGENTS.md](docs/AGENTS.md) maps questions to commands.
- Plan, then execute that plan: `yuma rescue --json` returns a `plan_id`; `yuma rescue --execute --plan <id> --yes`
  does that plan without measuring again.

## Tests

```powershell
.venv\Scripts\python.exe -m pip install pytest
.venv\Scripts\python.exe -m pytest tests -q
```

On macOS and Linux: `.venv/bin/python -m pytest tests -q`. CI runs all three (`.github/workflows/tests.yml`).

Tests only use temporary folders. `tests/conftest.py` gives every test its own `TEMP`, `TMP`,
`TMPDIR` and `LOCALAPPDATA`, and sets `YUMA_TEST_SANDBOX`: while it is set, yuma refuses to walk,
delete or run a cache tool outside that folder, so a test that misses a redirect fails instead of
cleaning your real temp folder.

From Windows, `YUMA_FAKE_MACOS=1 python -m pytest tests -q` runs the suite as if on macOS (an
import and dispatch check, not a substitute for a Mac).
