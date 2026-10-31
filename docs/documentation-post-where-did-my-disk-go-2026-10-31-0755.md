# Where Did My Disk Go? Three Days of a Full C: Drive, and What They Taught yuma

*A developer's recap of the disk rescue feature: idle-by-hours sessions, "is anyone using this?" checks, stale test folders, rebuildable build output, a one-command rescue, a drive-wide growth alarm, and output that an AI agent can read without wading through tables.*

---

## Table of contents

1. [The drive that kept filling up](#1-the-drive-that-kept-filling-up)
2. [Where we left off](#2-where-we-left-off)
3. [Three days, in numbers](#3-three-days-in-numbers)
4. [What went wrong, honestly](#4-what-went-wrong-honestly)
5. [The big picture](#5-the-big-picture)
6. [Problem one: "idle for 3 days" is too slow](#6-problem-one-idle-for-3-days-is-too-slow)
7. [Is anyone using this folder?](#7-is-anyone-using-this-folder)
8. [Asking Windows 4,688 times is too slow](#8-asking-windows-4688-times-is-too-slow)
9. [Stale folders: done in hours, young for a week](#9-stale-folders-done-in-hours-young-for-a-week)
10. [Build output: the stuff tools rebuild anyway](#10-build-output-the-stuff-tools-rebuild-anyway)
11. [One command when the disk is full: rescue](#11-one-command-when-the-disk-is-full-rescue)
12. [Finding the source: status and recent](#12-finding-the-source-status-and-recent)
13. [The alarm that names names](#13-the-alarm-that-names-names)
14. [Fixing the cause: relocate](#14-fixing-the-cause-relocate)
15. [The page file, explained](#15-the-page-file-explained)
16. [yuma's own mess: a 386 MB audit log](#16-yumas-own-mess-a-386-mb-audit-log)
17. [Output for agents](#17-output-for-agents)
18. [How we tested it](#18-how-we-tested-it)
19. [What we saw on a real machine](#19-what-we-saw-on-a-real-machine)
20. [Honest limits](#20-honest-limits)
21. [Try it yourself](#21-try-it-yourself)
22. [What's next](#22-whats-next)

---

## 1. The drive that kept filling up

It started with a short message: *"why my drive c is 10 GB, we need to freed"*.

That's an easy one, I thought. yuma cleans temp folders. Run it, free some space, done.

Then the next day the drive was at 4 GB. Then, the same evening, at **1 GB**. Each time yuma freed a good chunk, and each time something filled it back up within hours. A cleaner that you have to run three times a day isn't solving the problem. It's just bailing water.

So after the third cleanup I asked a different question: **what did this teach us about yuma?** Every time I'd had to reach past yuma (a hand-written script, a raw `rm -rf`, a guess about which folder was safe) marked a gap. This post is about closing those gaps.

---

## 2. Where we left off

Quick recap. yuma is a Windows cleaner and performance helper written in Python. Before this feature it could:

- clean temp files with a per-file age cutoff, quarantine instead of deleting, and undo,
- watch temp on a schedule, name the "families" of folders that leak, and act by policy,
- remove whole idle **Claude Code session folders** (`yuma scratch`), clear package caches through each tool's own command (`yuma caches`), and shrink or turn off `hiberfil.sys` (`yuma hibernate`),
- manage startup apps, time boots, and show who eats your RAM.

All of that worked. It just wasn't fast enough, sharp enough, or honest enough about *what it couldn't touch and why*.

---

## 3. Three days, in numbers

Here's what actually happened on the machine, in order:

| When | C: free | What I did | Freed |
|---|---|---|---|
| Day 1 | 10.6 GB | temp files older than 2 days, 389 idle sessions, package caches | 18.3 GB |
| Day 2, morning | 4.4 GB | temp files older than 1 day; deleted one project's sessions by hand | 8.9 GB |
| Day 2, evening | 1.3 GB | temp older than 1 day; sessions idle over an hour (raw delete first **blocked**, then approved) | about 25 GB |
| Day 4 | 11.5 GB | `yuma rescue`, the new feature | 19.8 GB |

Between the cleanups, the drive was losing roughly **25 GB a day**. Where to? Mostly into `%TEMP%\claude`, where Claude Code keeps a scratch folder per conversation. Five sessions from other projects held almost everything:

- a Rust project's session had **11.5 GB** of compiled build folders in its scratchpad (`p51\oldtarget`, `tgt-hear`, `tgt-theory`),
- two sessions of another project held 6.7 GB and 5.5 GB, one of them in background-task output files over 100 MB each,
- and `%TEMP%` itself kept growing test-run folders: `r42full`, `r48full`, `r37tmp`, `pubconc_repro_*`, each 0.5 to 2 GB.

---

## 4. What went wrong, honestly

Looking back at the session, the friction had a pattern:

1. **"Idle" was measured in days.** `yuma scratch` called a session idle after 3 days without writes. With 1 GB free, all 20 sessions holding 33 GB counted as "active", even though most had been quiet for hours.
2. **No way to pick one project.** "Delete amso" became `rm -rf` on a folder, with no dry-run, no audit trail.
3. **I had to guess what was in use.** I wrote `find -mmin -60` loops to see which sessions were still being written. The permission check in my environment then (rightly) stopped a raw delete across other sessions' folders.
4. **The temp cutoff missed the real culprits.** `yuma scan` with its default 7 days found **48 MB**. With no cutoff it found **25.5 GB**. The big folders were young, but finished.
5. **Finding the source took a custom script.** "What wrote to D: in the last 18 hours?" took a hand-written walker more than 10 minutes, and it reported `pagefile.sys` as **24 GB "written"**, which isn't growth at all.
6. **yuma was making its own mess.** Its audit log was **386 MB**, one JSON line per deleted file.
7. **The output fought the reader.** Tables wrapped at 80 columns when not in a terminal, so a project name took three rows. A confirmation prompt with nobody to answer it printed the whole preview, then aborted.

Each of those became a piece of this feature.

---

## 5. The big picture

```mermaid
flowchart TB
    subgraph Look["Look: read-only"]
        ST["yuma status\none line per area"]
        RC["yuma recent\nwhat was written lately"]
        PF["yuma pagefile"]
    end

    subgraph Find["Find what can go"]
        STL["stale\ntemp folders idle N hours"]
        SCR["scratch\nsessions idle N hours"]
        BLD["builds\nrebuildable output,\nbig task outputs"]
        TMP["temp files\nolder than N days"]
        CCH["caches\nnpm, pip, uv, pnpm, yarn"]
    end

    LIVE["In use?\nopen files (Restart Manager)\nworking directory\ncommand-line paths"]
    STL --> LIVE
    SCR --> LIVE
    BLD --> LIVE

    LIVE --> RES["yuma rescue\none plan, one confirmation,\nwhat stays and why"]
    TMP --> RES
    CCH --> RES

    RES --> AUD[("audit\none summary per run,\ndetail gzipped")]

    subgraph Prevent["Prevent"]
        REL["yuma relocate\nTEMP, CARGO_TARGET_DIR,\ncaches to another drive"]
        WATCH["yuma watch\ndisk-drop alarm,\nsessions as families"]
    end
```

Every "find" step asks the same question before it lists something as removable: **is anyone using this?** That one check is what makes it safe to work in hours instead of days.

---

## 6. Problem one: "idle for 3 days" is too slow

A 3-day window made sense when the worst case was a few hundred megabytes of old sessions. It doesn't when one session builds a Rust project three times in a morning.

The fix has three parts.

**Hours, not just days.** `yuma scratch --min-idle-hours 6` (and `rescue --idle-hours`) uses an hour-based window. The watch loop uses 2 hours when the disk is low (`scratch_emergency_idle_hours`).

**The transcript counts as activity.** Claude Code writes each conversation to `~\.claude\projects\<project>\<session>.jsonl`, and every turn updates it, even a turn that writes nothing to the scratch folder. A session where you're still chatting isn't idle, so yuma now looks at that file's time too. (The project folder names match between the two places, which makes this a simple lookup.)

**One row per session.** The old table grouped by project. The new one shows each session with what fills it:

```text
Session   Project                                    Size  Last write  State                                   Biggest part
8e3f5640  D--Day-One-Claude-Code-vademikum        10.4 GB          2m  live: grep.exe(15216), tail.exe(38160)  scratchpad\memprof 3.8 GB
ed02ace2  D--Day-One-Claude-Code-3d-object-creator 6.3 GB          1m  recent                                  scratchpad\r20 2.1 GB
4ba8baba  D--Day-One-Claude-Code-vademikum         5.4 GB          5m  live: sleep(8772), bash(26056)          tasks\bfvftvqim.output 5.0 GB
```

That last column alone would have saved an hour on day 2. "5 GB in one task output file" is a very different problem from "5 GB of builds".

And you can now aim: `--project amso` (a name or a glob), `--session 4ba8`, `--exclude-session 680f`. No more raw deletes.

---

## 7. Is anyone using this folder?

Time alone isn't enough. A `tail -f` can follow a log for hours without anything new being written. A test server can sit on its database file all afternoon. Deleting the folder underneath either one breaks it.

yuma now checks three signals, and a folder counts as **in use** if any of them fires:

1. **An open file.** Windows has a little-known service called the **Restart Manager**. Installers use it to ask "which programs have this file open, so I can ask them to close?" yuma asks the same question about a folder's newest files. Why the newest? Because whatever is still running is writing *those*, and checking 32 files is fast even in a folder with 100,000.
2. **A working directory.** If a shell or a build tool has its current directory inside the folder, it's in use.
3. **A command-line path.** If a process was started with a path inside the folder (`tail -f ...\tasks\x.output`), it's in use. Git Bash writes paths as `/c/Users/...` or `C:/Users/...`, so yuma normalises those before comparing. Without that, every Bash `tail` would be invisible.

The third signal came from a near miss during testing. `yuma builds` listed a 5.4 GB task output as "removable", and I'd just seen `tail` processes in that same session. A bug? I checked: the `tail` was following a *different* output file in the same session. The 5.4 GB one hadn't been opened, named, or written in over half an hour. The verdict was right, but only because I'd added the command-line check that morning. Before it, a `tail` on that exact file would have gone unnoticed, since `tail` reads without holding the kind of handle Restart Manager reports.

---

## 8. Asking Windows 4,688 times is too slow

The first version worked, and took **455 seconds** to plan a rescue. The stale-folder command took over 10 minutes.

The cause: `%TEMP%` had 4,688 top-level folders, and yuma started one Restart Manager session per folder. Each costs tens of milliseconds whether you ask about one file or a thousand.

The fix is a trick worth knowing. Ask about a **whole batch** of folders at once. If nobody holds any of their files (the usual case), you're done in one question. If someone does, split the batch in half and ask again, until you've found the folder that's in use. Thousands of idle folders cost a handful of questions:

```mermaid
flowchart LR
    A["2048 files from\n120 folders"] -->|"anyone?"| B{held?}
    B -->|no| C["all 120 free\n1 question"]
    B -->|yes| D["split: 60 + 60"]
    D --> E["ask each half,\nrecurse into\nthe held half"]
```

The build search had two hidden costs of its own. It tried to open a `CACHEDIR.TAG` file in *every* directory (a failed open is cheap, but not 100,000 times with an antivirus watching), and it compared every directory against a list of 4,700 folders to skip. Now it reads the tag from the directory listing it already has, uses a set lookup for skips, and searches top-level folders in parallel. **143 seconds became 11.**

---

## 9. Stale folders: done in hours, young for a week

`yuma clean` deletes *files* older than a cutoff, 7 days by default. That's a good, careful rule for random temp junk. It's useless for a test run that dumps 2 GB into `r42full` at 9:00 and finishes at 9:20: those files are "new" until next week.

`yuma stale` looks at **top-level folders** instead. A folder where nothing was written for `--idle-hours` (default 6) and nobody uses it goes whole.

It groups repeats by family, using the same naming yuma already used for leaks (`pubconc_repro_<rnd>` covers `pubconc_repro_su43jf4_`, `pubconc_repro_26qmho4e` and the rest). In the summary, the biggest folders are named directly, because a family like `<rnd>` (what `r42full` collapses to) tells you nothing:

```text
stale: 4688 folder(s) 13.5 GB idle 6h+; biggest r48full 2.1 GB, r42mfull 2.0 GB, r42full 1.9 GB, r37tmp 1.3 GB;
repeats pubconc_repro_<rnd> x3 975.9 MB, refresh_test_chroma_<rnd> x40 170.3 MB
```

Even here, the per-file age filter still runs during the delete, so a folder that came back to life between the plan and the delete keeps its new files.

---

## 10. Build output: the stuff tools rebuild anyway

Some folders are pure cache: delete them and the next build recreates them. The trick is recognising them reliably.

There's a small, old standard for exactly this: **`CACHEDIR.TAG`**. A tool that writes a cache folder can drop a file with that name inside, starting with a fixed signature line (`Signature: 8a477f597d28d172789f06886806bc55`). Backup tools use it to skip caches. Cargo writes one into every Rust `target` folder. yuma checks the signature, not just the name, so a random file called `CACHEDIR.TAG` doesn't fool it.

`yuma builds` finds:

| Kind | How it's recognised |
|---|---|
| Cargo `target`, other tagged caches | `CACHEDIR.TAG` with the right signature |
| Next.js build | a folder named `.next` |
| Node tool caches | `node_modules\.cache` (and nothing else inside `node_modules`) |
| Python | `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache` |
| Claude Code task output | `<session>\tasks\*.output` from `--task-mb` (50) up |

It searches temp and **every** session, live ones included. That sounds risky, but it's the point: a session can be busy talking to you while the three Rust build folders it made this morning sit unused. Each find still has to pass the in-use check and the `--idle-minutes` window (30). Add `--path D:\code` to search your projects too.

---

## 11. One command when the disk is full: rescue

On day 2 I ran six commands by hand, in a careful order, checking sizes in between. `yuma rescue` is that sequence:

```text
yuma rescue: plan
| Step    | What                                |     Size |
|---------+-------------------------------------+----------|
| stale   | 4687 temp folder(s) idle 6h+        |  13.5 GB |
| temp    | temp files older than 1d            | 358.2 MB |
| scratch | 9 Claude Code session(s) idle 6h+   |  30.0 KB |
| builds  | 89 build folder(s) / task output(s) |   5.4 GB |
| caches  | package caches: npm, pip, uv, pnpm  |   2.6 GB |
Plan: about 21.8 GB
Stays (in use, recent, or a system setting):
  session 8e3f5640 (D--Day-One-Claude-Code-vademikum) 10.4 GB: in use by grep.exe(15216), tail.exe(38160)
  session ef16b918 (D--Day-One-Claude-Code-amso) 2.5 GB: in use by tail.exe(6272), tail.exe(17656)
  temp vscode-stable-user-x64 239.9 MB: in use by Setup/Uninstall(29740), ...
  session ed02ace2 (D--Day-One-Claude-Code-3d-object-creator) 6.3 GB: written 1m ago
```

Two design choices matter here.

**No double counting.** Build folders inside a stale folder or an idle session are skipped (they're going anyway), and the temp-file step excludes both. The plan's total is what you'll actually get, give or take files that get locked in the meantime.

**"Stays" is part of the answer.** When I freed space by hand, the hardest question was always "and what's left, and why can't it go?" Rescue answers it every time: the session, its size, and the process using it. If you want that 10.4 GB back, now you know which window to close.

One plan, one confirmation, then each step in order, with the free space before and after.

---

## 12. Finding the source: status and recent

**`yuma status`** is the "where did my space go?" overview in one call:

```text
C: 11.5 GB free of 231.8 GB | D: 16.2 GB free of 270.4 GB | ...
temp 15.0 GB: 13.5 GB in 4688 folder(s) idle 6h+, 3 folder(s) in use
scratch 24.6 GB in 19 session(s): 7 in use 24.6 GB, 9 idle 6h+ 30.0 KB
caches 2.6 GB (npm 1.3 GB, uv 637.0 MB, pnpm 600.9 MB, pip 1.1 MB)
system files: C:\swapfile.sys 256.0 MB, D:\pagefile.sys 25.9 GB
free now: about 16.1 GB with `yuma rescue`
```

When the watch loop has history, the system drive gets a trend too (`-2.4 GB/day`).

**`yuma recent --drive D: --hours 18`** replaces my hand-written script, and fixes what it got wrong. The key idea: a file **created** inside the window is new, and its whole size is growth. A file that was only **changed** is listed at its size, but that is *not* growth: a 1.2 GB database that got one row added is still 1.2 GB, and it grew by kilobytes. My script added both together and reported "30 GB written" when real new data was closer to 6 GB.

`pagefile.sys`, `hiberfil.sys` and `swapfile.sys` are labelled separately. Windows touches them at every boot, so they always look "recently written".

How it reads the drive depends on rights:

- **Elevated**, it reads the **NTFS change journal**. NTFS keeps a running log of every create, write and delete on the volume (the "USN journal"), mainly so backup and search tools don't have to rescan everything. Reading it takes seconds even on millions of files.
- **Unelevated**, it walks the drive with 16 threads in parallel. Still minutes on a big drive, but much faster than one thread, and it says which method it used.

---

## 13. The alarm that names names

`yuma watch` already alerted on low disk, and on temp families that grew fast. But it had two blind spots.

First, **Claude Code sessions were invisible to it**. `%TEMP%\claude` is excluded from temp cleaning (live sessions write there), and the exclusion also hid it from the snapshots. Now each full snapshot records every session as a family of its own, `claude:<project>/<session id>`. The existing "grew fast" and "new family" alerts cover them for free.

Second, a **low-disk** alert tells you *that* you're low, not *why*, or that you're falling fast. The new **disk-drop** alert fires when free space falls by at least 2 GB at a pace over `disk_drop_gb_per_day` (20), and it names the families that grew most:

```text
free space fell 10.0 GB in 3.0h (80.0 GB/day); grew most: claude:D--...-pitch-editor/b07f486c +8.0 GB, r42full +1.0 GB
```

That's the alert I wanted on day 2.

---

## 14. Fixing the cause: relocate

Cleaning faster is good. Not filling the system drive at all is better. Most of what filled C: was tools writing to wherever `TEMP` points, plus Rust builds and package caches in their default spots.

`yuma relocate` shows where each one points now, and with `--to D:\yuma-redirect --execute` it sets user environment variables so they go elsewhere:

| Group | Variable | What moves |
|---|---|---|
| temp | `TEMP`, `TMP` | everything tools and tests write as scratch |
| cargo | `CARGO_TARGET_DIR` | Rust builds (one shared target folder, which Cargo supports) |
| npm, pip, uv, yarn | `npm_config_cache`, `PIP_CACHE_DIR`, `UV_CACHE_DIR`, `YARN_CACHE_FOLDER` | package caches |

The safety rules:

- **Nothing is moved.** Old folders stay until cleaned. Only programs started afterwards see the new paths.
- **The first value of each variable is saved**, and `yuma relocate --undo` puts every one back (or removes it, if it didn't exist before).
- **`--to` is required to apply.** yuma suggests the fixed drive with the most free space, but a USB disk can report itself as "fixed", and an unplugged temp drive breaks every program on the machine. On my machine the suggestion was `H:`, which I wouldn't have picked. You choose.

For a single command there's a lighter option: `yuma run --base D:\sandbox -- npm test` gives just that command a private, size-capped temp folder on D:, deleted when it exits.

---

## 15. The page file, explained

The D: drive report showed a 24 to 26 GB `pagefile.sys`. Worth understanding before touching.

The **page file** is disk space Windows uses as overflow for memory. When RAM fills up, less-used memory pages get written there. Windows also uses it to back the total amount of memory programs have *promised* to them (the "commit charge"), which is why its size matters even when you rarely run out of RAM. With "automatically manage" on, Windows sizes it generously.

`yuma pagefile` shows each page file, how much is in use now, and the **peak since boot**:

```text
Page file managed by Windows; RAM 31.9 GB
D:\pagefile.sys: 25.9 GB on disk, in use 2.4 GB, peak since boot 4.4 GB
Suggestion: a custom size of about 8.8 GB would give back ~17.0 GB.
```

The suggestion keeps twice the peak, and at least 4 GB. It's **suggest only**: yuma prints the steps (Settings or two PowerShell lines) but never changes it. A page file that's too small doesn't just slow things down, it makes programs crash with out-of-memory errors under load, and "peak since boot" is a short history. If you run big builds or VMs, keep it generous.

---

## 16. yuma's own mess: a 386 MB audit log

Every file yuma deletes was logged as one JSON line. That's thorough, and after a few big cleanups the log was **386 MB**. `yuma stats` read the whole thing every time.

The new layout:

- `audit.jsonl` gets **one summary line per target per run**: file count, bytes, and the five biggest folders.
- The per-file list goes to `logs\runs\<run>.jsonl.gz`, gzipped, kept 30 days.
- The summary file rotates at 20 MB.
- An old one-line-per-file log is **compacted on first use**: turned into daily summaries, with the original archived as gzip.

On the real machine: 386 MB became a **1.3 KB** summary file plus a **25.6 MB** archive. `stats` still reports the same totals (64.4 GB freed over 30 days).

---

## 17. Output for agents

This whole cleanup ran through an AI coding agent: me, driving yuma from a shell. That's a real way people use tools now, and yuma's output was built for eyes, not for a reader that pays for every character.

What cost the most:

- tables wrapping at 80 columns (the default when output isn't a terminal),
- long tables when one number was needed ("Total freed"),
- prompts that couldn't be answered: the preview ran, then "Aborted.", then the same command again with `--yes`.

What changed:

**`--json` and `--brief`, anywhere on the line.** `yuma status --brief` prints one line. `--json` prints exactly one object: `{"ok": true, "summary": "...", ...}`, sizes in bytes, times in Unix seconds. `YUMA_OUTPUT=json` sets it for a whole session. Commands that don't support it yet say so on stderr and print their normal output, rather than silently printing nothing.

**Wide tables outside a terminal.** 200 columns instead of 80, so one session is one row.

**Prompts that fail fast.** On Windows, a program run without a console often gets `NUL` as its input, and `NUL` claims to be a terminal. yuma checks for a *real* console. If nobody can answer, a command that would ask stops **before** any slow preview, with exit code 2 and the message `needs --yes to delete files`. Piped answers (`echo y | yuma clean --execute`) still work.

**A map.** [AGENTS.md](AGENTS.md) maps questions to commands ("where did the space go?" → `yuma status --brief`).

My rough guess is that this would have cut yuma's output in this session by about 70%. More importantly, most questions now take one call.

---

## 18. How we tested it

The suite grew from **208 to 231 tests**, all in temporary folders. No test touches real user data, runs a package manager, or edits the registry.

- **Audit**: 500 deletes become one summary line plus a gzip with 500 lines; a 20,000-line legacy log compacts once and is left alone the second time.
- **Output modes**: flags are stripped anywhere on the line, but not after `--` (so `yuma run -- npm test --json` passes `--json` to npm), and `startup` keeps its own `--json`. A `--json` command that would prompt exits 2 with a JSON error.
- **In use**: a fake Restart Manager holds one folder out of eight; the batch search finds it with fewer questions than folders. Git Bash `/c/...` paths and working directories both count.
- **Scratch**: 10 hours idle is not 3 days but is 6 hours; touching the transcript makes a session active; a session in use is never idle; `--project amso` removes only amso.
- **Stale**: an idle folder goes whole, a folder with one fresh file stays.
- **Builds**: a correct `CACHEDIR.TAG` counts, a wrong signature doesn't; `node_modules\.cache` goes but `node_modules\left-pad` stays; a task output named in a `tail` command line is kept.
- **Recent**: hand-built change-journal records (created, changed, folder, deleted) parse correctly; new vs changed adds up.
- **Relocate**: apply then undo restores the original `TEMP` and removes variables that didn't exist; a second apply doesn't overwrite the saved originals; without `--to` it only plans.
- **Watch**: sessions appear as `claude:` families; a 10 GB drop in 3 hours names the 8 GB session first.
- **Rescue**: the plan deletes nothing; execute removes the stale folder, old loose files and idle sessions, and keeps the fresh file and the active session.

One test failed on the first run, and it was the test that was wrong. It created build folders with fresh directory dates, and yuma correctly called them "recent". Good to see the guard working in the direction it should.

---

## 19. What we saw on a real machine

Everything above was tried on the same PC whose C: drive started this.

- **Live detection was real.** The seven sessions marked "in use" each had running `tail`, `grep`, `bash` or `node` processes tied to them. One of them was this very session.
- **Speed**: `builds` went from 143 s to 11 s; `status` takes 50 to 75 s on about 15 GB of temp (it walks it); `pagefile` and `relocate` take a second or two.
- **The final rescue** freed **19.8 GB**: C: went from **11.5 GB to 31.1 GB** free.

| Step | Planned | Freed | Why the difference |
|---|---|---|---|
| stale | 13.5 GB | 13.5 GB | |
| builds | 5.4 GB | 5.4 GB | |
| caches | 2.6 GB | 874 MB | pnpm only prunes packages no project links to; npm keeps a few folders |
| temp | 358 MB | 110 MB | the rest was locked by running programs |
| scratch | 30 KB | 30 KB | everything big was in use |

About 25 GB stayed on purpose, every item listed with its reason: sessions in use (10.4 GB, 5.4 GB, 2.5 GB), a session written a minute earlier (6.3 GB), and a VS Code installer that was still running.

---

## 20. Honest limits

1. **The change-journal path is untested on a real drive.** My shell wasn't elevated, so only the record parser has a test. Any error falls back to the walk, which is tested, but the fast path deserves a real run.
2. **"In use" is three signals, not proof.** A program that opens a file, writes, closes it and comes back hours later, with no working directory or path argument in the folder, looks idle. The idle window is the second guard: that's why it's 6 hours by default, not minutes.
3. **`status` is a walk.** A minute on a big temp folder. It's the right answer, not yet a fast one.
4. **"Changed" sizes aren't growth, and yuma can't tell you the growth.** It labels them honestly; it doesn't measure the delta.
5. **`CARGO_TARGET_DIR` changes how Rust builds behave.** One shared target folder works with Cargo, but it changes where your binaries end up. It's opt-in through `--only` for a reason.
6. **Family names can be useless.** `r42full` collapses to `<rnd>`. The summaries name folders directly for that reason, but the family grouping itself is weak on short mixed names.
7. **Task outputs of live sessions can go.** Once a big output file is idle 30 minutes and nobody has it open or named, `builds` considers it removable, even if its session might want to read it again. At 5 GB it was unreadable anyway, but it's a judgement call worth knowing about.
8. **Claude Code's folder layout is assumed**, not documented by Claude Code: `%TEMP%\claude\<project>\<session-uuid>` and `~\.claude\projects\<project>\<session>.jsonl`. If that changes, sessions stop being found, and nothing is deleted by mistake.

---

## 21. Try it yourself

```text
# 1. Where is the space?
yuma status

# 2. What would a rescue free, and what stays?
yuma rescue

# 3. Free it
yuma rescue --execute

# 4. Which sessions are big, and who is using them?
yuma scratch --min-idle-hours 6

# 5. What wrote to a drive lately? (run elevated for the fast path)
yuma recent --drive D: --hours 18

# 6. Stop it filling up again (plan first, then pick the drive yourself)
yuma relocate
yuma relocate --to D:\yuma-redirect --execute

# 7. For scripts and agents
yuma status --brief
yuma rescue --json
```

A good first session: run `yuma status`, then `yuma rescue` without `--execute`, and read the "Stays" list. That list is often more interesting than the plan, because it tells you which open window or forgotten `tail -f` is sitting on gigabytes.

---

## 22. What's next

Ideas I'm weighing, none promised:

- **A fast `status`** from the watch loop's last full snapshot, walking only when it's old.
- **A real elevated run of the change journal**, and maybe a scheduled task that reads it so the fast path works unelevated.
- **Growth for changed files**, by remembering sizes between runs instead of guessing.
- **Per-project `CARGO_TARGET_DIR`** instead of one shared folder.
- **Rescue in the dashboard**, with the "Stays" list one click from closing the right window.
- **JSON for the remaining commands** (`mem`, `report`, `watch`).

If your disk fills up in a way yuma didn't explain, tell me what it was. This feature came from three days of exactly that.

Thanks for reading, and may your C: drive stay boringly empty.
