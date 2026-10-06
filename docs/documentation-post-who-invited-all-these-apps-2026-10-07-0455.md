# Who Invited All These Apps? Teaching yuma to See, Judge and Safely Switch Off Your Startup Programs

*A developer's recap of what we built in this session: a startup-app scanner, a reversible on/off switch, undo, profiles, alerts, and a dashboard to drive it all.*

---

## Table of contents

1. [The itch that started it](#1-the-itch-that-started-it)
2. [A quick refresher: what is yuma?](#2-a-quick-refresher-what-is-yuma)
3. [The big picture](#3-the-big-picture)
4. [Where do apps hide? Six places Windows launches things](#4-where-do-apps-hide-six-places-windows-launches-things)
5. [The trick that makes disabling safe](#5-the-trick-that-makes-disabling-safe)
6. [From a raw list to an opinion: enrichment](#6-from-a-raw-list-to-an-opinion-enrichment)
7. [Spotting the sketchy stuff](#7-spotting-the-sketchy-stuff)
8. [Undo, the change log, and profiles](#8-undo-the-change-log-and-profiles)
9. [Noticing new arrivals and unused apps](#9-noticing-new-arrivals-and-unused-apps)
10. [The health score learns about startup](#10-the-health-score-learns-about-startup)
11. [The dashboard, and how we locked it down](#11-the-dashboard-and-how-we-locked-it-down)
12. [The command line](#12-the-command-line)
13. [How we tested something that touches the registry](#13-how-we-tested-something-that-touches-the-registry)
14. [What we saw on a real machine](#14-what-we-saw-on-a-real-machine)
15. [Honest limits](#15-honest-limits)
16. [Try it yourself](#16-try-it-yourself)
17. [What's next](#17-whats-next)

---

## 1. The itch that started it

You know the feeling. You press the power button, you go and make coffee, you come back, and the computer is *still* busy. The fan is going. The disk light is flickering. Eventually you open Task Manager and discover a parade of programs you don't remember asking for: a chat client, two "updaters", a game launcher you used once in 2023, a printer helper for a printer you no longer own.

Every one of those programs decided, on its own, that it deserved to start the moment you sign in. Each one costs a little memory, a little CPU, a little disk time, and together they add up to a slow start and a sluggish desktop.

The request that kicked off this session was simple to say and big to build:

> *Improve yuma to detect what apps exist at startup and run automatically, so we can disable and enable them from the dashboard. And propose ideas around this context.*

I answered with a list of ideas. The reply was two words: **"implement all."** So we did. This post walks through everything that landed, why each piece exists, and the design decisions I'm proudest of (and the ones I'm still a little nervous about).

I'm writing this as the person who built it, for people who use it or might want to build something like it. No prior knowledge of the Windows registry is needed. I'll explain as we go.

---

## 2. A quick refresher: what is yuma?

yuma is a small Windows tool that started life as a **temp-file cleaner** and grew into a performance helper. Before this session it could already:

- scan and clean temp folders (with quarantine, exclude rules and safe handling of junctions),
- watch the machine in the background and warn about memory leaks and orphaned processes,
- keep a run history and compute a **health score**,
- serve a **live dashboard** in your browser.

It's written in Python (typer for the CLI, rich for pretty terminal output, psutil for process data, pywin32 for Windows APIs, and the standard library's `http.server` for the dashboard, with no web framework needed).

Startup management is a natural fit: it's the other big reason a Windows machine feels slow. So this session extended yuma from "clean the mess" to "stop the mess from starting."

---

## 3. The big picture

Here is the whole feature at a glance. Read it left to right: the machine is scanned, the results are enriched with opinions, and three different "front doors" (CLI, background watcher, dashboard) use the same engine.

```mermaid
flowchart LR
    subgraph Machine["Your Windows machine"]
        R[Registry Run keys]
        F[Startup folders]
        T[Scheduled tasks]
        S[Auto-start services]
        U[Packaged apps - MSIX]
        P[Persistence spots]
    end

    B["WinBackend\n(the ONLY code that\ntouches the machine)"]
    Machine --> B

    B --> SCAN["scan()\ncollect + enrich"]
    SCAN --> KB["Knowledge base\nkeep / optional / unknown"]
    SCAN --> SIG["Signatures\n(who made it?)"]
    SCAN --> IMP["Impact\n(how heavy?)"]

    SCAN --> OPS["startup_ops\ntoggle - undo - profiles\nnew-entry alerts"]
    OPS --> DB[("SQLite store\nchange log - baseline - usage")]

    OPS --> CLI["yuma startup ...\n(CLI)"]
    OPS --> WATCH["yuma watch\n(alerts)"]
    OPS --> WEB["yuma serve\n(dashboard)"]
    OPS --> HEALTH["Health score"]
```

The most important box is the one labelled **WinBackend**. Everything that reads or writes the real machine goes through that one class. That sounds like a boring architectural detail, but it's the reason we could test a registry-editing tool without ever risking a real registry. More on that in [section 13](#13-how-we-tested-something-that-touches-the-registry).

---

## 4. Where do apps hide? Six places Windows launches things

The first surprise when you build this: there is no single "startup list." Windows has many separate mechanisms, built up over thirty years, and Task Manager's Startup tab only shows some of them. A program that really wants to run at boot has plenty of places to put itself.

yuma looks in all of these:

| # | Mechanism | Plain-English description | Can yuma switch it off? |
|---|-----------|---------------------------|-------------------------|
| 1 | **Run / RunOnce registry keys** | A list of "run this command at sign-in." Exists per user (HKCU) and machine-wide (HKLM), and there's even a separate 32-bit view of the machine-wide one. | Yes, reversibly |
| 2 | **Startup folders** | Drop a shortcut in a folder, it runs at sign-in. yuma opens each `.lnk` and resolves where it really points. | Yes, reversibly |
| 3 | **Scheduled tasks** | Tasks with a "when I log on" or "when the computer starts" trigger. Found through PowerShell's `Get-ScheduledTask`. | Yes |
| 4 | **Auto-start services** | Background services set to start automatically (third-party ones; Microsoft's own are skipped). | Yes, with `sc config` |
| 5 | **Packaged apps (MSIX)** | Store-style apps keep a "startup task" in their own registry area. | Yes (see caveats) |
| 6 | **Persistence spots** | Winlogon Shell/Userinit, Image File Execution Options debuggers, AppInit_DLLs, Active Setup. | **No: listed and flagged only** |

That last row deserves a note. Those spots are classic hiding places for malware, and they are also load-bearing parts of Windows. Disabling the wrong `Userinit` value can stop you from logging in at all. So yuma **shows** them and **flags** anything odd, but it deliberately never offers a switch. A tool that helps you clean up should never be the thing that bricks your sign-in.

Here's how a scan flows through those six sources:

```mermaid
flowchart TD
    A([yuma startup list]) --> B[collect_run]
    A --> C[collect_folder]
    A --> D[collect_tasks]
    A --> E[collect_services]
    A --> F[collect_uwp]
    A --> G[collect_persistence]
    B & C & D & E & F & G --> H[One merged list of StartupItem]
    H --> I{deep scan?}
    I -- yes --> J[enrich: signatures, impact, verdicts, flags]
    I -- fast mode --> K[skip slow steps]
    J --> L[Final list]
    K --> L
```

Every entry becomes a `StartupItem` with a stable key shaped like `source|scope|name`, for example `run|user|onedrive`. That key is how the CLI, the dashboard and the change log all agree on *which* entry they're talking about, even after a rescan.

---

## 5. The trick that makes disabling safe

This is my favourite part of the design, and the reason I felt comfortable shipping a "disable" button.

The naive way to disable a startup program is to **delete** its registry value. That works, but it's a one-way door: you've lost the command line, and if you ever want it back you have to remember what it was.

Windows already has a better mechanism, and it's the one **Task Manager's Startup tab** uses. Next to each startup list there's a hidden "approval" area, called `StartupApproved`. Each entry gets a small binary flag:

```
Enabled:   02 00 00 00  00 00 00 00 00 00 00 00
Disabled:  03 00 00 00  <timestamp of when it was disabled>
```

If the first byte is odd, the entry is disabled. Windows reads that flag at sign-in and simply *skips* the program. **The original entry is untouched.** Flip the byte back and it runs again. That's it: no data loss, nothing to remember.

```mermaid
sequenceDiagram
    participant You
    participant yuma
    participant Reg as Registry
    participant Win as Windows at sign-in

    You->>yuma: disable "Spotify"
    yuma->>Reg: Run\Spotify  (left exactly as is)
    yuma->>Reg: StartupApproved\Run\Spotify = 03 00 00 00 ...
    Note over Reg: Entry still exists, just flagged off
    Win->>Reg: Next sign-in: check the flag
    Reg-->>Win: disabled
    Win--xYou: Spotify is skipped
    You->>yuma: undo
    yuma->>Reg: StartupApproved\Run\Spotify = 02 00 00 00 ...
```

A nice side effect: because yuma uses the very same flag as Task Manager, **the two tools always agree.** When I ran the first real scan on my own machine, the OneDrive entry was already disabled (I'd done it months ago in Task Manager) and yuma reported it as off. That was the moment I knew the reading side was correct.

The other mechanisms get the closest equivalent:

- **Scheduled tasks** are disabled/enabled with the task scheduler's own disable/enable. The task path and name are passed to PowerShell through **environment variables**, never pasted into the command text. That matters: a task named something clever like `'; Remove-Item ...` can't turn into code.
- **Services** use `sc config <name> start= disabled` (or back to the original start type), and yuma remembers which services *it* touched.
- **MSIX apps** flip a `State` value (2 = enabled, 1 = disabled).

---

## 6. From a raw list to an opinion: enrichment

A list of 67 entries is information. It isn't *advice*. If I show you `RtkUIServer.exe`, you can't tell if it's important. So after collecting, yuma **enriches** each entry with context:

### Who made it? (Authenticode signatures)

Windows executables can be digitally signed. yuma batches all the file paths into one PowerShell call, reads each signature, and extracts the **publisher**: "Microsoft Corporation", "Spotify AB", and so on. Results are cached in `startup_sigs.json`, keyed by path, modified-time and size, so the next scan is fast and a changed file is re-checked automatically.

On my machine, 53 of 67 entries resolved to a named publisher.

### What is it? (the knowledge base)

A built-in set of rules maps names to a **verdict** and a **category**:

- **keep**: security software, input drivers, things that break your machine if removed
- **optional**: updaters, chat clients, launchers, "helpers"
- **unknown**: yuma doesn't know, so it doesn't pretend to

You can extend it yourself by dropping rules into `%LOCALAPPDATA%\yuma\startup_kb.json`. Your rules win over the built-in ones.

### How heavy is it? (impact)

Impact is a best-effort estimate, in two layers:

1. **Boot diagnostics** (Windows event 101, which records apps that degraded boot time), when available.
2. Otherwise, yuma looks at the **running process** for that entry (memory and CPU) and bins it into `low`, `medium` or `high`.

I want to be upfront: these are *estimates*, not stopwatch measurements. The dashboard labels them as such.

### Is it even there? (dead-target detection)

Plenty of entries point at programs that were uninstalled long ago. The registry still says "run this," Windows tries, and it fails every single boot. yuma checks whether each target file exists and marks the missing ones as **broken**. On my machine it found one: `RobloxPlayerBeta`, a leftover from an uninstall. That's a free win: disabling a broken entry can't possibly hurt.

### Is it duplicated?

Some apps register themselves twice (say, in HKCU and in a startup folder). yuma notices entries with the same target and marks them as duplicates.

---

## 7. Spotting the sketchy stuff

Startup is also where unwanted software lives, so yuma puts a small **suspicious** flag on entries that match patterns I'd want a human to look at:

- **LOLBins**: the entry launches a legitimate Windows tool (like `powershell.exe`, `mshta.exe` or `rundll32.exe`) in a way commonly used to hide what's really running.
- **Unsigned binary in a user-writable folder**: not signed, living somewhere any program can write (like `%TEMP%` or `%APPDATA%`). That combination is how a lot of junk gets in.
- **Invalid signature**: the file claims to be signed but the signature doesn't verify, meaning it may have been tampered with.

A flag isn't a verdict. Plenty of legitimate software trips the unsigned check. But it moves those rows to the top of your attention, and the dashboard shows exactly *why* each one was flagged.

These flags feed into the suggestions and into the health score, which we'll get to.

---

## 8. Undo, the change log, and profiles

Making changes easy is only half of being responsible. The other half is making them **easy to take back**.

### The change log

Every change yuma makes (including `--dry-run` previews, which are logged as such) is written to a small table in yuma's SQLite store: what, when, who asked (CLI or dashboard), whether it succeeded, and whether it's since been undone.

### Undo

```text
yuma startup undo        # revert the last change
yuma startup undo 3      # revert the last three
```

Undo reads the log, flips things back the same way they were flipped, and marks the log rows as undone so you can't undo the same thing twice.

### Profiles

Different days need different machines. Gaming night? You want the launcher and the GPU tools running and the office sync stuff off. Work day? The opposite. Profiles are **named sets of on/off states**:

| Profile | Idea |
|---------|------|
| `minimal` | Only what's marked "keep" stays on. Everything optional is off. |
| `gaming` | Turns off work and office-type categories, leaves the gaming ones. |
| `work` | Turns off gaming launchers and entertainment, leaves productivity tools. |
| *your own* | `yuma startup profile save <name>` snapshots the current state. |

Applying a profile first builds a **plan** (a list of "enable this, disable that") and shows it before doing anything. The plan only includes entries that actually need to change, so applying the same profile twice is a harmless no-op.

```mermaid
stateDiagram-v2
    [*] --> Enabled
    Enabled --> Disabled: disable (manual, suggestion, or profile)
    Disabled --> Enabled: enable
    Disabled --> Enabled: undo
    Enabled --> Enabled: dry-run (logged only)
    note right of Disabled
        Original entry kept.
        Nothing is ever deleted.
    end note
```

### Protected entries

A handful of entries are marked **protected** (think: security software, input drivers). From the CLI you need an explicit `--force` to touch them. From the **web dashboard you can't force them at all.** The most dangerous action has the highest bar, and the lowest-trust interface (a browser) gets the strictest rules.

---

## 9. Noticing new arrivals and unused apps

A cleanup tool that you run once is helpful. One that **keeps watching** is better, because startup lists don't stay clean. Installing one program often adds three new auto-start entries.

### New-entry detection

yuma keeps a **baseline** of the entries it has seen. On every background tick, it compares the current list to the baseline and raises an alert for anything new: *"a new startup entry appeared: X, from publisher Y."* The very first scan only **seeds** the baseline so you aren't greeted with 67 alerts on day one.

### "Unused" detection

Some startup apps run all day but you never actually *use* them. They have no visible window, ever. yuma samples which running processes own a visible window (using Windows' `EnumWindows` through ctypes) and records usage in a table. An entry that's been running but never shown a window for `startup_unused_days` (default 7) gets surfaced as a candidate to turn off.

### Suggestions

All of those signals roll up into a ranked **suggestions** list, most obviously safe first:

1. **Broken**: the target doesn't exist. Zero risk.
2. **Suspicious**: worth a look.
3. **Heavy and optional**: high impact, verdict says optional.
4. **Unused**: running but never seen.
5. **Optional**: merely "optional".

`yuma startup suggest` shows the list with the reason next to each; `--apply` disables them after a confirmation, and `--broken-only` restricts that to the zero-risk tier.

---

## 10. The health score learns about startup

yuma already had a 0-100 health score built from temp size, memory-leak rate, orphan processes, locked files and free disk. Startup is clearly part of "how healthy is this machine," so it became a sixth ingredient.

The weights were rebalanced so they still sum to 100:

```mermaid
pie showData
    title Health score weights
    "Temp size" : 30
    "Leak rate" : 20
    "Orphans" : 20
    "Locked files" : 10
    "Free disk" : 10
    "Startup" : 10
```

The startup penalty looks at **two things and takes the worse one**: how many entries are enabled (beyond a comfortable 4, scaling up to about 14), and how many estimated seconds they add at boot (scaling up to about 20). On top of that, each suspicious entry adds a small extra penalty (capped, so one bad row can't drown out everything else).

If startup hasn't been scanned yet, the part is shown honestly as **"not scanned"** with no penalty, instead of pretending to be perfect.

Two existing tests asserted the old weights, so I updated them. That's the sort of change worth calling out rather than hiding.

---

## 11. The dashboard, and how we locked it down

The browser dashboard (`yuma serve`) gained a **/startup** page: a filterable, sortable table, a toggle per row, bulk actions, profile controls, the suggestions panel, undo, and a recent change log.

```text
+--------------------------------------------------------------------------+
|  yuma - startup apps          ~12s est. boot delay | 51 on | 6 heavy      |
+--------------------------------------------------------------------------+
|  [ filter... ]  [All] [Enabled] [Disabled] [Optional] [Flagged] [Broken] |
+--------------------------------------------------------------------------+
|  [x] | Name          | Publisher        | Impact | Verdict  | State      |
|  [ ] | OneDrive      | Microsoft        | medium | optional | (o  ) off  |
|  [x] | Spotify       | Spotify AB       | high   | optional | (  o) on   |
|  [ ] | RobloxPlayer  | -                | -      | BROKEN   | (  o) on   |
|  [ ] | SecurityHlth  | Microsoft        | low    | keep     |  locked    |
+--------------------------------------------------------------------------+
|  Profile: [ gaming v ] [Apply]   [Disable selected]   [Undo]             |
+--------------------------------------------------------------------------+
|  Suggestions:  RobloxPlayerBeta - target file is missing                 |
|  Change log:   10:42  disable  Spotify  ok  (dashboard)                  |
+--------------------------------------------------------------------------+
```

*(Sketch of the layout. The real page is live HTML.)*

### Why the security work matters

Here's the uncomfortable truth: **a web page that can change your startup apps is a web page that can be attacked.** Any other tab open in your browser can try to send requests to `localhost`. If we were careless, a malicious website could silently turn off your antivirus launcher.

So the dashboard is **read-only by default.** You have to opt in:

```text
yuma serve --allow-changes
```

And even then, every write has to pass a gauntlet:

```mermaid
flowchart TD
    REQ([POST from the browser]) --> H{Host header\nis ours?}
    H -- no --> X1[403 refuse]
    H -- yes --> A{--allow-changes\nturned on?}
    A -- no --> X2[405 refuse]
    A -- yes --> O{Origin matches\nHost?}
    O -- no --> X3[403 cross-origin]
    O -- yes --> C{Content-Type is\napplication/json?}
    C -- no --> X4[415 refuse]
    C -- yes --> T{Per-run token\nmatches?}
    T -- no --> X5[403 bad token]
    T -- yes --> S{Body under 64 KB\nand valid JSON?}
    S -- no --> X6[400 refuse]
    S -- yes --> P{Protected entry?\nNeeds admin?}
    P -- yes --> X7[refused with a clear reason]
    P -- no --> OK([Change applied and logged])
```

In plain words:

- **A secret token** is generated every time the server starts and embedded in the page. Writes must send it in an `X-Yuma-Token` header, and it's compared in constant time so timing can't leak it. A different website can't know it.
- **Requiring JSON** blocks the simplest cross-site form tricks, because browsers can't send that content type cross-origin without a permission check.
- **The Origin header must match the Host**, which stops other sites from posting to us.
- **The Host header is checked** too, which defends against *DNS rebinding*, a trick where an attacker's domain suddenly resolves to `127.0.0.1`.
- **Bodies are capped at 64 KB** so nobody can make the server swallow gigabytes.
- **Protected entries can't be forced** from the web, and **machine-wide entries need an admin-elevated yuma**. If you start `serve --allow-changes` without elevation, yuma tells you so up front, instead of letting you click and fail.
- Every page update uses `textContent`, never `innerHTML`, so a malicious startup entry named `<script>...` can't inject code into the dashboard.

Is that overkill for a localhost tool? I don't think so. Features that change system state deserve defense in depth, and none of these checks was expensive to add.

### Keeping the dashboard fast

A full scan takes about seven seconds (signatures, boot log, process checks). You don't want a page that freezes for seven seconds on every refresh. So the server keeps a **cached scan**, refreshed on a background thread every ten minutes and on demand (`?refresh=1`, or right after any change). The health score reads from that same cache.

---

## 12. The command line

Everything the dashboard does is available from the terminal too, and a few things are CLI-only. Here's the full map:

```text
yuma startup list                  everything that starts by itself
    --json                         machine-readable
    --source run|folder|task|service|uwp
    --only enabled|disabled|suspicious|dead|optional
    --fast                         skip slow checks
    --system                       include built-in Windows tasks

yuma startup disable <name...>     turn off (reversible)
yuma startup enable  <name...>     turn back on
    --dry-run                      show what would happen
    --force                        (disable only) allow protected entries
    --yes                          skip the confirmation

yuma startup undo [N]              revert the last N changes
yuma startup log                   what yuma has changed
yuma startup suggest [--apply] [--broken-only]
yuma startup profile list|save|apply|delete [name]
```

A few small choices that make it pleasant:

- **You don't have to type the full key.** `yuma startup disable spotify` works. yuma tries an exact key, then an exact name, then a substring. If more than one entry matches, it lists them and asks you to be specific instead of guessing.
- **`--dry-run` everywhere.** See exactly what *would* happen first.
- **`--force` exists only on the CLI.** Overriding protection takes a deliberate, typed flag.

The older command `yuma optimize --disable` was also upgraded: it used to **delete** the registry value. Now it goes through the same reversible toggle, so even the old path can be undone.

And the background watcher got smarter: `yuma watch` now scans for startup changes on each tick and prints new entries as they appear. There are two new policy settings (in the TOML policy file):

```toml
startup_alerts = true        # alert when a new startup entry appears
startup_unused_days = 7.0    # flag apps running this long with no window
```

---

## 13. How we tested something that touches the registry

Writing tests for a tool that edits the registry, scheduled tasks and services is genuinely scary: one wrong assertion run on a real machine could change real settings.

The solution was the `WinBackend` boundary from the architecture diagram. `WinBackend` is the **only** class that touches Windows. Everything else (scanning, toggling, undo, profiles, even the HTTP API) takes a backend object and calls its methods.

In tests, I swap it for a `FakeBackend`: an in-memory pretend Windows with fake registry keys, fake files and fake scheduled tasks. Same interface, zero risk.

```mermaid
flowchart LR
    subgraph Prod["In real use"]
        A1[startup.scan] --> W[WinBackend]
        W --> RW[(Real registry,\ntasks, services)]
    end
    subgraph Test["In tests"]
        A2[startup.scan] --> FK[FakeBackend]
        FK --> MEM[(Plain Python dicts)]
    end
```

That gave us **34 new tests**, covering:

- parsing of commands into targets (including a real-world gotcha: `Userinit` ends with a trailing comma, which initially made it look "dead"),
- scanning each of the six sources,
- the enable/disable byte logic,
- undo, profiles and new-entry detection,
- usage tracking and the health score,
- the watcher tick,
- and the **HTTP API itself**, including: missing token rejected, wrong origin rejected, read-only mode returns 405, protected and admin-needed entries refused, bulk changes and dry-run.

The full suite now sits at **129 passing tests** (95 before this session, plus 34 new).

A word on the test-writing itself: while reviewing, I found a couple of assertions that could never fail (`... or True`, and a chain of `and "string" and` that was always truthy). Those *look* like tests but protect nothing, so I rewrote them into real checks. A passing test that can't fail is worse than no test, because it gives false confidence.

---

## 14. What we saw on a real machine

Unit tests tell you the logic is right. They can't tell you whether the real Windows behaves the way the fake one does. So, with deliberate caution, I ran **read-only** scans on a real machine:

| Measurement | Result |
|-------------|--------|
| Entries found | **67** |
| Currently enabled | 51 |
| High impact | 6 |
| Broken (target missing) | 1 (`RobloxPlayerBeta`) |
| With a resolved publisher | 53 of 67 |
| Deep scan time | about 7 seconds |
| OneDrive (previously disabled in Task Manager) | correctly shown as **off** |

I also launched the dashboard with `--allow-changes` and poked it: the pages returned 200, a POST without the token was refused with 403, and `/api/status` came back with all six health parts including `startup`.

What I **did not** do is flip a real startup entry on or off while testing. I used `--dry-run` only. Tooling that changes your machine should earn trust gradually, and I'd rather you try the first real toggle yourself, deliberately, with undo one command away.

---

## 15. Honest limits

No tool is finished, and pretending otherwise isn't useful to you. Here's what I know is imperfect:

1. **Boot-impact numbers are estimates.** The Windows boot diagnostics event isn't always present, and its field names vary between Windows versions. On my machine that lookup returned nothing, so impact came from running-process stats. Treat "high / medium / low" as a hint, not a benchmark.
2. **The knowledge base is intentionally simple.** For example, the `*updater*` pattern is loose; it flagged "Logi Options+" as optional because of a name match. It's marked *optional*, not *remove*, and you can override it in `startup_kb.json`, but it's a reminder that name-matching has false positives.
3. **MSIX startup toggling is the least-proven mechanism.** Flipping the registry `State` value matches how Windows stores it, but it's the path I've exercised least against real packaged apps. If something there misbehaves, undo and tell me.
4. **Machine-wide entries need an elevated process.** That's Windows doing its job, not a bug. yuma refuses clearly instead of failing halfway.
5. **The persistence spots (Winlogon, IFEO, AppInit_DLLs, Active Setup) are view-only** by design.

---

## 16. Try it yourself

All commands assume you're in the project folder with the dependencies installed.

**See what's starting up** (read-only, safe):

```text
yuma startup list
yuma startup list --only suspicious
yuma startup list --only dead
yuma startup list --json > startup.json
```

**Get advice:**

```text
yuma startup suggest
```

**Make a change safely** (preview first, then do it, then undo it):

```text
yuma startup disable spotify --dry-run
yuma startup disable spotify
yuma startup log
yuma startup undo
```

**Use profiles:**

```text
yuma startup profile list
yuma startup profile apply gaming --dry-run
yuma startup profile save my-setup
```

**Use the dashboard:**

```text
yuma serve                     # read-only view
yuma serve --allow-changes     # lets you toggle from the browser
```

Then open the address it prints and click **startup apps**. For machine-wide entries, run the terminal as Administrator.

**Keep an eye on new arrivals:**

```text
yuma watch
```

---

## 17. What's next

A few directions I'd love feedback on:

- **Smarter rules.** Tighten the loose knowledge-base patterns and let the community contribute and share `startup_kb.json` files.
- **Better boot measurement.** Pull real per-app timings from more sources so impact stops being an estimate.
- **A guided first run.** A friendly walk-through for "disable the safe things" so newcomers don't have to read a table of 67 rows.
- **Elevated helper.** A way to perform machine-wide changes without running the whole dashboard as Administrator.
- **Real-world mileage on MSIX.** If you use many Store apps, your reports will teach me more than any amount of guessing.

---

## Closing thoughts

When I started this session, the goal sounded modest: "show me what runs at startup." What we ended with is a small system with a clear spine:

- **See everything**: six sources, merged into one honest list.
- **Understand it**: who made it, how heavy it is, whether it's broken or suspicious.
- **Change it safely**: the same reversible flag Task Manager uses, with dry-run, undo and a full log.
- **Stay aware**: alerts for new arrivals, suggestions for dead weight, a health score that cares.
- **Never trust the browser blindly**: read-only by default, token, origin and host checks.

The design principle I kept coming back to is simple: **make the right thing easy and the risky thing hard**. Disabling should be one click and one undo. Touching Windows' sign-in machinery should be impossible from here.

If you try it, I'd genuinely like to hear what it finds on your machine, especially anything it flagged that surprised you, and anything it called "keep" that you think deserves better. Open an issue, share a rule file, or send a patch.

Thanks for reading, and happy booting.

*Built in this session and committed as `4826c9a`: "feat: startup apps - scan, reversible toggle, undo, profiles, alerts, dashboard".*
