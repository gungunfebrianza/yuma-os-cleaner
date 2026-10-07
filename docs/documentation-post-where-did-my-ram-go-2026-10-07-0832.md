# Where Did My RAM Go? Teaching yuma to Name the Apps, Catch the Leaks and Close the Hogs

*A developer's recap of the memory monitor: per-app RAM, leak and spike detection, hidden kernel growth, a "close these apps" button with seat belts, and alerts that tell you before Windows starts crawling.*

---

## Table of contents

1. [The question I kept asking Task Manager](#1-the-question-i-kept-asking-task-manager)
2. [Where we left off](#2-where-we-left-off)
3. [The big picture](#3-the-big-picture)
4. [Problem one: Task Manager's list is the wrong shape](#4-problem-one-task-managers-list-is-the-wrong-shape)
5. [Grouping by app, and the honest caveat about "shared" memory](#5-grouping-by-app-and-the-honest-caveat-about-shared-memory)
6. [What is "svchost.exe", really?](#6-what-is-svchostexe-really)
7. [Inside Chrome: the tab problem](#7-inside-chrome-the-tab-problem)
8. [Memory that no process owns](#8-memory-that-no-process-owns)
9. [Problem two: telling a leak from a busy afternoon](#9-problem-two-telling-a-leak-from-a-busy-afternoon)
10. [Spikes: the sudden gigabyte](#10-spikes-the-sudden-gigabyte)
11. [Kernel drift: the leak with no name](#11-kernel-drift-the-leak-with-no-name)
12. [Startup apps meet RAM](#12-startup-apps-meet-ram)
13. [Plain-language advice](#13-plain-language-advice)
14. [Closing apps, with seat belts](#14-closing-apps-with-seat-belts)
15. [Alerts, and why they don't nag](#15-alerts-and-why-they-dont-nag)
16. [Remembering: RAM by hour of day](#16-remembering-ram-by-hour-of-day)
17. [The health score grows a memory part](#17-the-health-score-grows-a-memory-part)
18. [Where it shows up: CLI, dashboard, reports](#18-where-it-shows-up-cli-dashboard-reports)
19. [How we tested it](#19-how-we-tested-it)
20. [What we saw on a real machine](#20-what-we-saw-on-a-real-machine)
21. [Honest limits](#21-honest-limits)
22. [Try it yourself](#22-try-it-yourself)
23. [What's next](#23-whats-next)

---

## 1. The question I kept asking Task Manager

You know the moment. The fan spins up, the browser stutters, switching windows takes a full second. You press Ctrl+Shift+Esc, click the "Memory" column, and stare at a list.

And the list doesn't answer your question.

You wanted to know **"what is eating my RAM?"** What Task Manager gives you is a long scroll of 60 or 80 rows. Some are called `chrome.exe`, and there are twenty of them. Some are called `svchost.exe`, and there are forty. None of them tells you *why* it's big, *whether it's getting bigger*, or *what you can safely do about it*.

So I asked for three things, and they became this feature:

> 1. **Name the culprit**: group the noise into "apps", and say which app is the biggest.
> 2. **Tell me if it's getting worse**: separate a normal busy moment from a real memory leak.
> 3. **Help me act**: suggest something sensible, and let me close the hog without a dozen clicks, safely.

This post is the story of how all of that works, why I made the choices I did, and where it's still imperfect. I'll try to explain the Windows memory details as I go, because understanding them is the difference between trusting a number and being fooled by it.

---

## 2. Where we left off

Quick recap for anyone joining now. yuma is a Windows cleaner and performance helper written in Python. Before this feature it could:

- clean temp files and track which programs keep refilling them (the "leak rate" of your temp folder),
- find orphaned processes and files that are locked,
- list, explain and reversibly toggle startup apps, and time your boots,
- show all of it on a small local dashboard (`yuma serve`) with a single health score out of 100.

What it didn't know about was **RAM**. Disk was covered. CPU-ish things like orphans were covered. Memory, which is what actually makes a machine *feel* slow most of the time, was a blind spot. Now it isn't.

---

## 3. The big picture

Here's the whole feature in one picture. A sampler reads the processes every 30 seconds, a tracker turns raw numbers into a view, and that single view feeds the CLI, the dashboard, the alerts, the health score and the reports.

```mermaid
flowchart LR
    subgraph Sampling["Every 30 seconds"]
        PS["psutil\nall processes"]
        SYS["System numbers\nRAM, page file,\ncommit charge,\nkernel pools"]
        SVC["Service map\nsvchost pid to\nservice names"]
    end

    PS --> TR["MemTracker\ngroup by app,\nkeep history"]
    SYS --> TR
    SVC --> TR
    ST["Startup apps list\n(from the last feature)"] --> TR
    BASE[("mem_boot\nthe first sample\nafter boot")] --> TR

    TR --> DET["Detectors\nleaks, spikes,\nkernel drift"]
    DET --> VIEW["One 'view' dictionary"]
    TR --> VIEW

    VIEW --> CLI["yuma mem"]
    VIEW --> DASH["Live dashboard"]
    VIEW --> ADV["Plain-language advice"]
    VIEW --> HEALTH["Health score\n(memory part)"]
    VIEW --> ALERT["Toast alerts\n(--notify)"]
    VIEW --> HIST[("mem_hourly\nmem_sys_hourly\nhistory")]
    HIST --> REP["Report:\nRAM by hour of day"]

    DASH --> KILL["Close selected apps\n(guarded)"]
```

The thing I like most about this layout is the **single view**. Every screen reads the same dictionary, so the CLI, the dashboard and the alerts can never disagree about who the biggest app is.

---

## 4. Problem one: Task Manager's list is the wrong shape

Imagine you ask "who is using my fridge?" and I answer with a list of every individual fork, plate and cup that is in there. Technically true. Not helpful.

Windows reports memory **per process**. But what *you* think about is **per app**. When you say "Chrome is using a lot," you mean *all* of Chrome, which in reality is a crowd of separate processes:

```mermaid
flowchart TB
    subgraph What_Windows_shows["What Windows shows you"]
        c1["chrome.exe  310 MB"]
        c2["chrome.exe  280 MB"]
        c3["chrome.exe  95 MB"]
        c4["chrome.exe  410 MB"]
        c5["...17 more..."]
    end
    subgraph What_you_actually_want["What you actually want"]
        A["Chrome\n21 processes\n5.6 GB"]
    end
    c1 --> A
    c2 --> A
    c3 --> A
    c4 --> A
    c5 --> A
```

So the first job is **grouping by executable name**. Twenty-one `chrome.exe` rows collapse into one line: *Chrome, 21 processes, 5.6 GB*. Suddenly the biggest culprit is obvious. That is exactly what happened on my own machine when I first ran it (section 20).

Each group knows how many processes it has, how much RAM it uses in total, what share of all used memory that is, and how it has been changing over the last while.

---

## 5. Grouping by app, and the honest caveat about "shared" memory

Here's the thing I want to be upfront about, because it's the kind of detail that makes a monitor lie to you without meaning to.

Windows has several ways to count "how much memory does this process use." The one Task Manager shows by default is roughly the **working set**: the memory currently sitting in RAM for that process. Two problems:

1. **Shared memory is counted more than once.** If twenty Chrome processes all map the same library into RAM, each one's working set includes it. Add the twenty up and you've counted that library twenty times.
2. Working set isn't what you'd *free* if you closed the process.

```mermaid
flowchart LR
    subgraph RAM["Physical RAM"]
        L["Shared library\n50 MB (stored once)"]
        P1["Process 1 own data\n100 MB"]
        P2["Process 2 own data\n100 MB"]
    end
    P1 -. "counts library" .-> L
    P2 -. "counts library" .-> L
```

Process 1's working set reads 150 MB. Process 2's reads 150 MB. Their sum says **300 MB**. The truth in RAM is **250 MB**. The more processes an app has, the bigger the overcount.

I didn't want to hide this, and I didn't want to throw away the familiar number either. So yuma tracks **both**:

| What yuma tracks | What it means | Why it's there |
|---|---|---|
| **Working set (`rss`)** | What Task Manager roughly shows. May double-count shared pages. | Familiar, and what most people compare against. |
| **Private bytes** | Memory that belongs to that process alone. | Closer to "what you get back if it closes." |

The main table uses working set, because that's the number you'll cross-check against Task Manager, and it's labelled honestly. The private figure is kept alongside it so the picture stays truthful. I would rather give you two numbers and explain them than one number that quietly misleads.

---

## 6. What is "svchost.exe", really?

Every Windows user has asked it at least once: *"Why is `svchost.exe` using 800 MB? What IS that?"*

`svchost.exe` is a **host**. Windows packs many background services into a small number of shared `svchost.exe` processes, so the process name tells you nothing. The *services inside it* are what matter: Windows Update, the search indexer, networking, and so on.

yuma asks Windows which services each `svchost.exe` process hosts (psutil exposes this through `win_service_iter`) and joins it onto the process list by process id:

```mermaid
flowchart LR
    A["svchost.exe\npid 1840\n620 MB"] --> B{"service map"}
    B --> C["WSearch\n(Windows Search)"]
    B --> D["SysMain\n(Superfetch)"]
    B --> E["BITS\n(background transfer)"]
```

In the "Biggest single processes" table you'll see a **Hosts** column. The row that used to say only `svchost.exe` now says which services live there. Now you know whether to blame the indexer, and you know it before you start Googling.

---

## 7. Inside Chrome: the tab problem

Here's a limitation I hit and have to be straight about: **I can't tell you which browser tab is the heavy one.**

Chrome (and Edge, and other Chromium browsers) keeps a process per tab, but the mapping from "process" to "the tab titled *Gmail*" lives inside the browser. Getting at it from outside would require debugging hooks that I deliberately don't want yuma to use. A cleaner tool shouldn't be poking into your browser.

What I **can** do is read the process's command line. Chromium processes are launched with a flag like `--type=renderer` or `--type=gpu-process`. That is public, harmless information, and it gives a **role breakdown**:

```mermaid
pie showData
    title Chrome, 21 processes, split by role (illustrative)
    "Tab renderers" : 14
    "Extensions" : 3
    "Utility / network" : 2
    "GPU" : 1
    "Browser (main)" : 1
```

You get lines like *"chrome.exe: renderer x14 (3,900 MB), extension x3 (410 MB), gpu x1 (320 MB)"*. That already answers the useful questions: *is it the tabs, or is it an extension gone wild?*

Two details worth knowing:

- Reading command lines costs a little, so yuma only does it for apps that have **at least four processes**. A single `notepad.exe` has no interesting roles.
- For the "which tab" question, yuma simply tells you the right tool: Chrome's own **Task Manager** (press **Shift+Esc** inside Chrome). I'd rather point you to the accurate tool than invent an answer.

---

## 8. Memory that no process owns

Add up every process on the machine. Now compare that to "RAM in use." They don't match, and the gap is not an error.

```mermaid
flowchart TB
    subgraph TOTAL["RAM in use: 16.0 GB"]
        direction LR
        X["Owned by processes\n12.4 GB"]
        Y["Owned by nobody\n3.6 GB"]
    end
    Y --> Y1["Kernel and drivers"]
    Y --> Y2["File cache"]
    Y --> Y3["Hardware reserved"]
```

That "owned by nobody" slice is the **kernel** (Windows itself), **drivers**, and **caches**. It's normal for it to be a few gigabytes. It becomes a problem only when it *grows and keeps growing*, which usually means a misbehaving driver. Task Manager's process list cannot show this at all, because by definition no process owns it.

yuma reports it explicitly as **"memory no process owns"**, and (section 11) watches how it changes over time.

---

## 9. Problem two: telling a leak from a busy afternoon

A **memory leak** is a program that keeps grabbing memory and never gives it back. It's the classic "my PC was fine in the morning and is crawling by evening" cause.

The hard part is not spotting growth. Memory goes up all the time, and legitimately. You opened a big spreadsheet. A video loaded. If yuma shouted "LEAK!" every time something grew, you'd turn it off within a day.

So the detector is deliberately **skeptical**. An app is only flagged when *all* of these hold:

| Test | Threshold | What it protects against |
|---|---|---|
| **Enough data** | at least **20 samples** over at least **10 minutes** | Judging from a couple of readings. |
| **Fast enough** | trend of at least **100 MB per hour** | Slow, harmless creep. |
| **Big enough** | grew by at least **80 MB** in total | Tiny apps with a large *percentage* change. |
| **Steady** | at least **70% of steps are non-decreasing** | A jump up and then back down, which is not a leak. |

The trend itself comes from a **least-squares slope**, which is just the "best straight line through the dots" calculation. It's more stable than comparing the first reading to the last, because one odd reading can't skew it.

```mermaid
xychart-beta
    title "Leak vs. busy moment (illustrative, MB over 40 minutes)"
    x-axis "Minutes" [0, 5, 10, 15, 20, 25, 30, 35, 40]
    y-axis "App memory (MB)" 200 --> 1000
    line "Leaking app: climbs steadily" [220, 290, 370, 450, 540, 610, 700, 790, 880]
    line "Busy app: jumps, then settles" [220, 230, 600, 610, 590, 420, 300, 250, 240]
```

The steady climb trips the detector. The jump-then-settle shape fails the "steady" test and is correctly ignored. And when an app *is* flagged, it shows up as **"possible leak"**, with the word "possible" on purpose. yuma sees a pattern. It can't read the program's source code.

---

## 10. Spikes: the sudden gigabyte

A leak is a slow burn. A **spike** is the opposite: something suddenly takes a huge amount of memory. Maybe a runaway process, a bad import, or a game that loaded far more than expected. The leak detector would take ages to notice, since it needs a trend, so spikes get their own faster check.

An app counts as having spiked when it satisfies all of these:

- it uses **at least 1 GB right now**,
- it jumped by **at least 800 MB** compared with earlier,
- it's now **at least 4 times** its recent minimum,
- yuma has **at least 60 seconds** of history for it.

One subtle rule I'm fond of: if an app wasn't running in an earlier sample, it counts as **0 MB** then. That means a program launching and immediately grabbing 3 GB is correctly seen as a spike (from 0 to 3 GB), not ignored for "having no history."

```mermaid
sequenceDiagram
    participant S as Sampler
    participant T as Tracker
    participant U as You
    S->>T: 12:00:00 game.exe not running (0 MB)
    S->>T: 12:00:30 game.exe 150 MB
    S->>T: 12:01:00 game.exe 3,100 MB
    T->>T: now ≥ 1 GB, jump ≥ 800 MB, ≥ 4x minimum, ≥ 60 s history
    T->>U: "game.exe jumped recently"
```

---

## 11. Kernel drift: the leak with no name

Remember the memory nobody owns? Leaks inside drivers and the kernel are the nastiest kind, because no app is to blame and closing programs won't help. The only cure is a reboot or a driver update.

To catch this, yuma reads the **kernel pools** (the *paged* and *non-paged* pools, the kernel's working memory) straight from Windows via the `GetPerformanceInfo` call, which it reaches through `ctypes`. No extra install needed.

But a raw number like "non-paged pool: 410 MB" means nothing alone. Is that high? Low? So yuma keeps a **boot baseline**: the very first sample after each boot is saved into a small table (`mem_boot`). From then on, it compares *now* against *just after boot*:

```mermaid
flowchart LR
    B["Just after boot\nunowned: 3.1 GB\nnon-paged: 180 MB"] --> C{"Two or more hours later..."}
    N["Now\nunowned: 4.9 GB\nnon-paged: 520 MB"] --> C
    C -->|"unowned +1.8 GB\n(over +1500 MB)"| F1["Flag: unowned memory is growing"]
    C -->|"non-paged +340 MB\n(over +300 MB)"| F2["Flag: kernel pool is growing"]
```

The rule is intentionally conservative: it waits **at least two hours** after boot, and flags either **+1500 MB of unowned memory** or **+300 MB of non-paged pool**. That avoids false alarms from the normal settling-in that happens right after startup. When it does fire, the advice is honest: this is likely a driver, and the practical fix is a restart.

On the live page you'll see a line like *"Since 3 hours ago (first sample after boot): memory no process owns +1.8 GB, kernel non-paged pool +340 MB."* It only shows once at least ten minutes have passed, so it never prints a meaningless number.

---

## 12. Startup apps meet RAM

The previous features gave yuma a list of everything that launches with Windows. This one gave it a list of what's using memory right now. The obvious next step: **join them**.

```mermaid
flowchart LR
    A["Startup list\nDiscord, Spotify,\nOneDrive, Steam..."] --> J{"Match by\nexe name"}
    B["Running processes\nand their RAM"] --> J
    J --> R["Started with Windows,\nholding RAM now:\nDiscord 540 MB (6 procs)\nSpotify 410 MB\nOneDrive 190 MB"]
```

The result is a new table: **"Started with Windows, holding RAM now."** Instead of "Discord starts at boot" and, separately, "Discord uses a lot of RAM," you get both facts in one row. That is the decision-making view: *"This thing launches itself every day **and** costs me 540 MB the whole time. Do I want it?"*

It also reaches back into the startup page, which gained a **"RAM now"** column that you can sort. Click the header and the memory-hungriest autostart apps float to the top, one click from switching them off (reversibly, as always).

---

## 13. Plain-language advice

Numbers are only half the job. A sorted table still leaves you to work out what to do, so yuma turns the view into a short list of advice lines, each tagged by seriousness (`bad`, `warn`, `info`):

- *"Chrome runs 21 processes using 5.6 GB. Shift+Esc in Chrome shows which tab is heavy."*
- *"Discord starts with Windows and holds 540 MB right now."*
- *"Commit charge is at 92% of the limit; Windows may start refusing allocations."*
- *"Memory no process owns has grown by 1.8 GB since boot; this points at a driver. Restarting is the likely fix."*

The rule I set for myself: **every warning must come with a next step**, even if the next step is just "here's the right tool to look deeper." A scary message with no action is just anxiety.

### What is "commit charge"?

You'll see this term, so here's the plain version. Windows promises memory to programs before it's physically used. The total of those promises is the **commit charge**, and the cap is the **commit limit** (roughly RAM plus page file). If you approach the limit, Windows starts failing allocations, and programs crash even if "free RAM" looks fine. yuma shows it as, for example, *"commit 29.7 of 53.9 GB"* and alerts when it passes 95%.

---

## 14. Closing apps, with seat belts

This is the part I thought hardest about, because it's the first time the dashboard can **do something destructive** to running programs.

On the live page, each app row has a checkbox. Tick the hogs, press **Preview closing selected** to see what *would* happen, then **Close selected**, which asks you to confirm. The same thing exists on the command line: `yuma mem --free chrome.exe`, which previews by default.

Killing a process loses unsaved work, and a web page that can kill processes is also a juicy target for abuse. A random website you visit shouldn't be able to make your computer close programs. So the safety design is layered. Think of it as several locked doors in a row:

```mermaid
flowchart TB
    R["POST /api/mem/free"] --> G1{"Server started with\n--allow-changes?"}
    G1 -->|no| X1["Refused"]
    G1 -->|yes| G2{"Per-run secret token\nin the header?"}
    G2 -->|no| X2["Refused"]
    G2 -->|yes| G3{"Content type is JSON?"}
    G3 -->|no| X3["Refused"]
    G3 -->|yes| G4{"Origin header matches\nthis page?"}
    G4 -->|no| X4["Refused"]
    G4 -->|yes| G5{"Preview or execute?"}
    G5 -->|"preview (default)"| P["Show what would close"]
    G5 -->|execute| G6{"Protected app?"}
    G6 -->|yes| X5["Refused with a reason"]
    G6 -->|no| K["Close it,\nverifying create_time first"]
```

Plainly, in order:

1. **Off by default.** The server must be started with `--allow-changes`. Without it, the controls don't even appear.
2. **A secret token** is generated fresh each time the server runs and baked into the page. Other websites can't guess it.
3. **JSON content type required.** Browsers can't send that cross-site without a permission check, which blocks the simplest forged requests.
4. **Origin check.** The request must come from the page yuma itself served.
5. **Preview first.** The default action closes nothing. It only reports.
6. **A protected list.** Some programs are never closeable from here: `explorer.exe` (your desktop), `claude.exe`, `python.exe` (which could be yuma itself), and Windows' own core processes. Anything on the list is refused with a reason you can read.
7. **A final identity check before killing.** Process ids get *reused* by Windows. If a program closes and a different one reuses its id between preview and execute, you'd kill the wrong thing. So yuma compares each process's **creation time** against what it saw in the preview, and skips any mismatch.

That last one is a favourite of mine. It's invisible when everything is fine, and it's the reason this feature can't take out the wrong program on a busy machine.

Every closure is also written to the event log (`mem-free`), so there's a record of what was closed and how much memory it held.

---

## 15. Alerts, and why they don't nag

With `yuma serve --notify`, yuma sends a Windows toast notification when something genuinely needs attention:

| Alert | Fires when | Won't repeat for |
|---|---|---|
| **RAM pressure** | memory use reaches 90% | 1 hour |
| **Commit pressure** | commit charge reaches 95% of the limit | 1 hour |
| **Possible leak** | an app passes the leak test | 6 hours |
| **Memory spike** | an app passes the spike test | 6 hours |
| **Kernel growth** | unowned memory or the non-paged pool drifts past its threshold | 6 hours |

The right-hand column matters as much as the left. An alert that repeats every 30 seconds is worse than none. Each kind has a **cooldown**, remembered in the database, so a persistent condition tells you once and then waits. Pressure alerts (which change fast) get one hour. Leak and spike alerts (which describe a stable fact about an app) get six.

The toast is sent on a background thread so that a slow notification system can never stall the sampler.

---

## 16. Remembering: RAM by hour of day

Live numbers tell you about *now*. But the most useful patterns are slow: *"my RAM is always worst around 15:00,"* or *"that app is huge every morning."*

To learn this without a giant database, yuma uses **running sums per hour**. Each sample is folded into a small row for that hour (count, total, peak), via a SQLite upsert. Averages are computed on demand. Two tables hold it:

- `mem_sys_hourly`: overall RAM per hour,
- `mem_hourly`: per-app RAM per hour, but only for the **top 8 apps** each time, so the table stays small.

Old rows are trimmed by the same pruning that already handled the rest of the history.

The report then turns that into a section called **"RAM by hour of day"**, with a bar for each hour and sentences such as:

> *"RAM is fullest around 15:00 (78% on average) and emptiest around 05:00 (41%). Chrome averages 5.1 GB and peaks around 14:00."*

```mermaid
xychart-beta
    title "Average RAM used by hour of day (illustrative)"
    x-axis "Hour" ["06", "08", "10", "12", "14", "16", "18", "20", "22"]
    y-axis "Percent used" 30 --> 90
    bar [42, 55, 68, 72, 78, 74, 66, 61, 52]
```

One detail on honesty: when averaging an app, hours in which it wasn't among the top 8 count as **zero**, not as "missing." Otherwise a program that's only occasionally big would look permanently big.

---

## 17. The health score grows a memory part

yuma already summarised your machine in one score out of 100. Memory is a major part of how a machine feels, so it joins the score. To keep the total at exactly 100, the other weights were trimmed:

| Part | Before | Now |
|---|---:|---:|
| Temp size | 30 | 25 |
| Leak rate | 20 | 15 |
| Orphans | 20 | 15 |
| Locked files | 10 | 10 |
| Free disk | 10 | 10 |
| Startup | 10 | 10 |
| **Memory** | — | **15** |
| **Total** | 100 | 100 |

The memory penalty is computed from two pressures, taking whichever is worse:

- **RAM used**: 70% is fine; the penalty climbs toward its maximum at 95%.
- **Commit charge**: fine up to 75% of the limit; worst at 95%.

Then a flat extra is added for leak and spike suspects (capped, so a handful of findings can't dominate). If the sampler hasn't run yet, the part reads **"not sampled"** with zero penalty, so a fresh start never looks falsely unhealthy.

---

## 18. Where it shows up: CLI, dashboard, reports

### On the command line

```text
yuma mem                       # who is eating RAM right now
yuma mem --top 25              # show more rows
yuma mem --watch 30            # sample twice, 30 s apart, show who is growing
yuma mem --free chrome.exe     # PREVIEW closing every Chrome process
yuma mem --free chrome.exe --execute        # really close them (asks first)
yuma mem --free chrome.exe --execute --yes  # really close them, no prompt
```

The output has an overall line (*"RAM 55% used: 29.6 of 53.9 GB ..."*), the apps table with a per-hour trend and flags, the role breakdowns, the biggest single processes with service names, the startup-apps-holding-RAM table, and the advice.

`--watch` is the "show me who is growing" mode. With no history yet, a single sample can't know about trends, so it takes a second sample after your chosen wait and computes rates from the two.

### On the live dashboard

`yuma serve` now has a **RAM card** next to the others and a full **memory section**: the apps table (with the checkboxes if `--allow-changes` is on), the role lines, the since-boot line, and the startup-RAM table. The dashboard builds everything with `textContent` only, never `innerHTML`, and a test enforces that, so process names can't smuggle markup into the page. The page's content security policy is `default-src 'none'`, which blocks anything it wasn't explicitly allowed to load.

### In the report

The HTML report gains the **"RAM by hour of day"** section from the previous chapter, shown only once there's history. Until then it says plainly: *"No RAM history yet. Run `yuma serve` for a few hours and it fills in."*

---

## 19. How we tested it

Memory is a moving target, so tests can't depend on what your machine happens to be doing. Everything that makes a decision takes **plain data in**, so tests feed it numbers they control:

- **Grouping and roles**: hand-built process lists, including a fake Chrome with typed command lines.
- **Leaks**: synthetic series. A steady climb must flag; a jump-then-settle must not; too little history must not.
- **Spikes**: including the rule that "absent counts as zero."
- **Kernel drift**: baselines and "now" values just under and just over each threshold.
- **Startup join**: a fake startup list matched against fake processes.
- **Close-apps endpoint**: the whole guard chain. No token, wrong content type, wrong origin, a protected app, a mismatched `create_time`: each must be refused.
- **Alerts**: cooldowns fire once, then stay quiet, then fire again after the window.
- **Health and report**: the new weights, and the hour-of-day maths.
- **Dashboard safety**: a test asserts the page never uses `innerHTML`.

The full suite stands at **179 passing tests**. Two older tests had pinned the previous health weights, so I updated those on purpose, which is exactly the kind of change a test suite should make you notice.

---

## 20. What we saw on a real machine

Tests are one thing. I also ran it on my own PC.

- **Chrome showed up as a single line: 21 processes, about 5.6 GB.** That was the biggest app by a wide margin, and the one I'd have guessed, but it was good to *see* the number.
- **Commit charge read 29.7 of 53.9 GB**, comfortably under the limit. Healthy, and a reminder that "free RAM" and "committed" are different stories.
- **`yuma serve` returned memory data with 15 app groups** and **8 startup apps** joined to their running memory.
- The role breakdown separated Chrome's tab processes from its helpers.

I did **not** click through the live dashboard's close-apps buttons in a real browser during testing. The endpoint logic is covered by tests, and the page script passes a syntax check, but the buttons themselves deserve your eyes. If anything looks off when you try them, please tell me.

---

## 21. Honest limits

Every tool has edges. Here are this one's:

1. **No per-tab names.** I can show roles and point you to Chrome's own Task Manager, but not name the heavy tab.
2. **Working sets overcount shared memory.** Group totals can be higher than what you'd actually reclaim. Private bytes are tracked to keep this visible, but the main number is the familiar one.
3. **"Possible leak" is a guess from a pattern.** A program that legitimately grows steadily (a long video render, a database loading) can look like a leak. That's why the wording is "possible."
4. **Kernel drift tells you *that*, not *which driver*.** Pinpointing a driver needs tools like Windows' pool tracking, which is beyond what a friendly cleaner should do.
5. **History needs time.** Leak detection needs 10+ minutes of samples; hour-of-day patterns need hours or days of `yuma serve` running.
6. **Closing an app loses unsaved work.** The preview, the confirmation and the warning text exist for a reason. Save first.
7. **Admin-only processes.** Some system processes can't be fully inspected without elevation, and yuma simply shows what Windows allows.

---

## 22. Try it yourself

```text
# 1. A snapshot right now
yuma mem

# 2. Measure who is growing over 30 seconds
yuma mem --watch 30

# 3. Run the live dashboard with alerts
yuma serve --notify

# 4. ...and let it close apps from the page (opt in)
yuma serve --notify --allow-changes

# 5. Preview freeing an app from the terminal
yuma mem --free chrome.exe
```

A good first session: run `yuma mem`, look at the top three apps, read the advice, and see whether the startup-RAM table shows anything that launches itself and sits there. Then leave `yuma serve` running for a day and look at the report's "RAM by hour of day" section. That pattern is often the most surprising part.

---

## 23. What's next

Ideas I'm weighing, none promised:

- **Per-tab help for Chromium browsers** through a clearly opt-in, clearly explained route.
- **Smarter private-memory totals** so group sizes reflect what you'd truly reclaim.
- **A "gaming mode" preset**: one click to preview closing a saved list of apps before you launch something heavy.
- **Driver hints** when kernel drift is flagged, using what Windows already exposes.
- **Browser-tested dashboard controls**: a proper end-to-end check of the close-apps buttons.

If one of those would matter to you, or you hit a case where yuma blamed the wrong app, tell me. The tool gets better from the real machines it meets.

Thanks for reading, and may your RAM always be mostly free.
