# Did It Actually Help? Teaching yuma to Time Your Boots and Prove What Disabling Startup Apps Saved

*A developer's recap of the boot timing feature: a logon probe, measured per-app cost, and honest before/after verdicts for every change you make.*

---

## Table of contents

1. [The question nobody could answer](#1-the-question-nobody-could-answer)
2. [Where we left off](#2-where-we-left-off)
3. [The big picture](#3-the-big-picture)
4. [Problem one: what does "boot time" even mean?](#4-problem-one-what-does-boot-time-even-mean)
5. [Source one: Windows' own diary](#5-source-one-windows-own-diary)
6. [Source two: the logon probe](#6-source-two-the-logon-probe)
7. [What each app really cost](#7-what-each-app-really-cost)
8. [Problem two: how do you prove a change helped?](#8-problem-two-how-do-you-prove-a-change-helped)
9. [The verdict engine, step by step](#9-the-verdict-engine-step-by-step)
10. [A worked example with real-looking numbers](#10-a-worked-example-with-real-looking-numbers)
11. [Where it shows up: CLI and dashboard](#11-where-it-shows-up-cli-and-dashboard)
12. [Installing the probe, and what it touches](#12-installing-the-probe-and-what-it-touches)
13. [How we tested time itself](#13-how-we-tested-time-itself)
14. [What we saw on a real machine](#14-what-we-saw-on-a-real-machine)
15. [Honest limits](#15-honest-limits)
16. [Try it yourself](#16-try-it-yourself)
17. [What's next](#17-whats-next)

---

## 1. The question nobody could answer

In the last post I told you how yuma learned to find every program that launches itself when Windows starts, and how to switch them off safely and reversibly. At the end, I admitted something uncomfortable: **the "how much does this slow my boot?" numbers were guesses.**

A program using a lot of memory got labelled "high impact." One using a little got "low." It's a reasonable rule of thumb, but think about what it means in practice. You disable three apps, you reboot, and then you wonder:

> *"Was that actually faster? Or am I imagining it?"*

And yuma had no answer. It could tell you what it *changed*. It couldn't tell you whether the change *mattered*.

That bothered me more than any missing feature. A tool that says "trust me, this will help" without ever checking is a tool asking for faith. I'd rather build one that shows its work.

So the goal for this session was simple to state:

> **Measure real boot behaviour, and use it to tell people, honestly, whether a change helped.**

Two ideas, built together:

1. **Real timing**: replace guesses with measurements wherever possible.
2. **Before/after proof**: line every change up against the boots that came before and after it, and give a verdict you can trust, including "can't tell yet."

This post walks through how it works, why it's designed the way it is, and where it's still imperfect.

---

## 2. Where we left off

Quick recap for anyone joining now. yuma is a Windows cleaner and performance helper written in Python. Its startup-apps feature can:

- list everything that starts automatically (registry Run keys, startup folders, scheduled tasks, services, Store apps),
- explain each entry (publisher, verdict, broken, suspicious),
- turn entries off and on **reversibly**, with a full change log and undo,
- do all that from the CLI or from a locked-down web dashboard.

What it lacked was a stopwatch. Everything about "impact" was inferred from what a program looked like while running, not from what it did *during boot*.

---

## 3. The big picture

Here's the whole feature on one page. Two measurement sources go in, one table of boots comes out, and a verdict engine reads that table next to the change log.

```mermaid
flowchart LR
    subgraph Sources["Where boot data comes from"]
        W["Windows boot diagnostics\n(event 100 - when logged)"]
        P["yuma logon probe\n(works everywhere)"]
    end

    W --> T[("boots table\nSQLite")]
    P --> T
    P --> O[("startup_obs\nper-app cost per boot")]

    L[("startup change log\nwhat you turned on/off, when")]

    T --> E["effects()\nbefore vs after each change"]
    L --> E
    O --> I["Measured impact\nreplaces the guess"]

    E --> CLI["yuma startup effect"]
    T --> CLI2["yuma startup boots"]
    E --> DASH["Dashboard: Boot time section"]
    I --> LIST["yuma startup list\nimpact: measured / boot log / ~guess"]
```

Notice the two inputs. I wanted this to work **even on machines where Windows keeps no boot records**, and as you'll see in section 14, mine is exactly such a machine.

---

## 4. Problem one: what does "boot time" even mean?

Before measuring anything, I had to decide *what* to measure, and it turned out to be a surprisingly slippery question.

When you say "my computer takes forever to start," you might mean any of these:

```mermaid
gantt
    title What "boot time" can mean
    dateFormat  X
    axisFormat  %s s
    section Before you touch anything
    Firmware / logo           :a1, 0, 8
    Windows loads             :a2, 8, 20
    section You
    Typing your password      :crit, a3, 28, 25
    section After the desktop appears
    Startup apps load, disk and CPU churn :a4, 53, 45
    Machine finally feels responsive      :milestone, 98, 0
```

- **Power on to the logo.** Mostly firmware. Startup apps can't change this.
- **Logo to the sign-in screen.** Windows itself. Startup apps barely matter.
- **Typing your password.** Entirely you. This varies wildly and has nothing to do with software.
- **Desktop appears until the machine feels responsive.** *This* is the part startup apps wreck, and it's the part you actually feel.

That last stretch is what I decided to measure. I call it the **settle time**: how long after the desktop appears until CPU and disk go quiet and stay quiet.

Two reasons this is the right measure:

1. **It's what startup apps affect.** Every program you disable removes work from exactly this window.
2. **It ignores you.** Because it starts counting when the desktop appears, a slow password or a coffee break doesn't pollute it. (On my own machine the gap between power-on and desktop was *seven minutes*, which was me being away. A naive "total boot time" would have been useless.)

---

## 5. Source one: Windows' own diary

Windows quietly keeps a performance diary. A log called *Diagnostics-Performance* records, after each boot, a summary event (ID 100) with fields like:

| Field | Meaning |
|-------|---------|
| `BootTime` | Total boot duration |
| `MainPathBootTime` | Time until the desktop appears |
| `BootPostBootTime` | Time **after** the desktop until things go idle |
| `BootNumStartupApps` | How many startup apps it counted |

`BootPostBootTime` is the exact same idea as my settle time. When Windows provides it, yuma uses it, because it's Windows' own measurement.

yuma reads those events through PowerShell, converts each one into a boot record (the boot's start is the event's timestamp minus its duration), and stores it. It does this at most once an hour so it never slows you down.

The catch, and it's a big one: **many machines never write this log.** Home editions, trimmed-down installs, certain policies, or Windows simply having decided not to. When I queried mine, I got zero events back.

Which is why the second source exists.

---

## 6. Source two: the logon probe

If Windows won't keep a diary, yuma keeps its own. The **logon probe** is a small routine that runs just after you sign in and answers one question: *how long until this machine goes quiet?*

Here's what happens, step by step:

```mermaid
sequenceDiagram
    participant Win as Windows
    participant Task as Logon task (20s delay)
    participant Probe as yuma probe
    participant DB as yuma database

    Win->>Win: You sign in, desktop (explorer.exe) starts
    Note over Win,Task: 20 seconds pass so the shell can start
    Win->>Task: Trigger fires
    Task->>Probe: yuma startup probe run --quiet
    Probe->>Probe: Find when explorer.exe started (desktop time)
    Probe->>Probe: Am I too late? (more than 2 min after desktop)
    alt too late
        Probe->>DB: Record "late", no timing
    else on time
        loop every second, up to 5 min
            Probe->>Probe: CPU under 20% AND disk under 5 MB/s?
        end
        Note over Probe: quiet for 15 s in a row = settled
        Probe->>Probe: Settle time = when it went quiet minus desktop time
        Probe->>Probe: Snapshot CPU, disk, memory of every startup program
        Probe->>DB: Save boot row + per-app costs
    end
```

### The settle rule

The rule is deliberately simple, and written so it can be tested:

- A moment is **busy** if total CPU is at or above **20%**, *or* disk traffic is at or above **5 MB/s**.
- The machine has **settled** once it has been continuously quiet for **15 seconds**.
- The recorded settle time is when the quiet *began*, not when yuma finished confirming it (otherwise every boot would carry an extra 15 seconds of padding).
- If it never settles within **5 minutes** of the desktop appearing, it records a capped "timed out" value rather than waiting forever.

Here's what that looks like over time. The shaded stretch is what gets reported:

```text
CPU / disk busy?   (# = busy, . = quiet)

t+0s                                                        t+60s
 ##########################.......  ##..........................
 |<--------- busy --------->|       |burst|<--- quiet 15s+ ---->|
                                            ^
                                  settle time = here
```

Notice the little burst in the middle. If something wakes up after a brief quiet spell, the clock for "quiet" **restarts**. That matters: plenty of apps do their heavy lifting a few seconds late, and a naive "first quiet moment" rule would call the boot finished too early. I wrote a test specifically for this (section 13).

### "Too late" is a feature, not a failure

If you start the probe 10 minutes after signing in, the busy part is long over and any number it produced would be fiction. So if the probe starts more than **2 minutes** after the desktop appeared, it records nothing and says so. I'd rather have a gap in the data than a lie in it.

### One probe per boot

Run it twice in the same session? The second run notices the boot was already timed and returns "already" instead of overwriting good data with a worse reading.

---

## 7. What each app really cost

The probe does a second job at the moment the machine settles. It looks at every **enabled** startup entry and asks the running processes: *what have you consumed so far?*

For each program it records:

| Measurement | Why it matters |
|-------------|----------------|
| **CPU seconds** used since start | Real compute the app burned during boot |
| **Disk traffic** (MB read + written) | Disk contention is a classic boot-slowing culprit |
| **Memory** (MB) | Context |
| **Launch offset** | How many seconds after the desktop it started |

Because the probe runs *right at boot*, those cumulative CPU and disk numbers are almost entirely boot-time cost. That's a big upgrade over my old approach, which looked at a process hours into a session.

yuma keeps the **median over the last five probed boots** for each program, so one freak boot doesn't define an app.

### Turning measurements into an impact number

Then comes a conversion. Impact in milliseconds is:

```
impact = (CPU seconds x 1000) + (disk MB / 100 MB/s x 1000)
```

In words: CPU seconds count as-is, and disk traffic is converted into time using an assumed 100 MB/s disk. The label follows:

- **high**: 2.5 seconds or more
- **medium**: 0.8 seconds or more
- **low**: below that

I want to be honest that the 100 MB/s figure is an assumption, not a measurement of *your* disk, and that CPU seconds spread across several cores don't add up to wall-clock delay one-for-one. So this is still a model. But it's a model fed with **real numbers about real boots**, and the next section is how I keep myself honest about it.

### Three levels of trust, and the label tells you which

yuma now prefers its sources in this order, and **tells you which one it used**:

```mermaid
flowchart TD
    Q["How heavy is this startup app?"] --> A{"Windows boot log\nhas data for it?"}
    A -- yes --> B["Use that\nlabel: boot log"]
    A -- no --> C{"yuma measured it\nduring real boots?"}
    C -- yes --> D["Use the measurement\nlabel: measured"]
    C -- no --> E{"Is it running now?"}
    E -- yes --> F["Guess from memory and CPU\nlabel: estimate (shown with ~)"]
    E -- no --> G["unknown"]
```

In the dashboard, an impact reads like `high (2.6 s, measured)` or `medium (~0.5 s)`. A tilde means "this is a guess." A source word means "this came from a real boot." No more mystery about how much to trust a number.

---

## 8. Problem two: how do you prove a change helped?

Measuring boots is half the job. The other half is the question that started it all: *did my change help?*

You might think: "boot before, boot after, subtract." If only. Here's why that fails:

```text
Boot times for the same PC, same config, five boots in a row:

  62 s    58 s    71 s    55 s    64 s
```

**Boot times are noisy.** Disk caches, Windows updates running in the background, a sync client deciding to re-index, even how long the network took to connect: they all move the number by ten seconds or more with no change on your part.

So if you disable an app, your next boot takes 55 seconds, and your last one took 62, did you save 7 seconds? Or did you just get a lucky boot? With a single sample each side, **you cannot know**. Most "boot optimizer" tools happily claim the win anyway.

yuma refuses to. It needs multiple boots on each side, compares **medians** (which shrug off outliers), and checks the difference against the **observed noise** before it says anything.

---

## 9. The verdict engine, step by step

Here is exactly how a verdict gets made. I'll keep the code out of it and describe the logic, because the logic is the point.

### Step 1: Group changes into experiments

If you disable Spotify, then Zoom, then Teams over ten minutes, those are really one experiment: "I cleaned up my startup." Changes made within **30 minutes** of each other form one **batch**.

Inside a batch, only the **net** result counts. If you disabled an app and then undid it, it's as if you never touched it. A batch where everything cancels out produces no verdict at all.

Dry runs and failed changes never count either, because they didn't change the machine.

### Step 2: Pick which boots to compare

For each batch, yuma looks at two groups of boots:

- **Before**: up to the last **5** boots that happened *after the previous batch* and *before this one*.
- **After**: up to the first **5** boots that happened *after this batch* and *before the next one*.

That "between neighbouring batches" rule matters. Without it, a change made last week would get blamed (or credited) for boots influenced by a different change made yesterday.

```mermaid
flowchart LR
    subgraph prev["Earlier batch"]
        B0["change A"]
    end
    subgraph win1["Boots (window 1)"]
        b1["60s"]:::boot
        b2["61s"]:::boot
    end
    subgraph cur["This batch"]
        B1["change B"]
    end
    subgraph win2["Boots (window 2)"]
        b3["50s"]:::boot
        b4["49s"]:::boot
    end
    subgraph next["Next batch"]
        B2["change C"]
    end
    B0 --> win1 --> B1 --> win2 --> B2
    classDef boot fill:#dbeafe,stroke:#2563eb,color:#111
```

*Batch B is judged using only the boots between A and B (before) and between B and C (after).*

### Step 3: Compare medians, with a noise margin

When both sides have **at least 2 boots**, yuma computes:

- the **median** of each side,
- the **delta** (after minus before),
- the **noise**: the larger of 2 seconds or half the spread (max minus min) of either side.

Then the verdict is plain:

| Condition | Verdict |
|-----------|---------|
| delta is *more negative* than the noise | **faster** |
| delta is *more positive* than the noise | **slower** |
| otherwise | **no clear change** |

That noise margin is the heart of the honesty. If your boots normally wobble by ±6 seconds, a 4-second "improvement" is inside the wobble, and yuma says so instead of claiming credit.

### Step 4: The other verdicts

Not every situation has an answer yet, and yuma says exactly why:

| Verdict | Meaning |
|---------|---------|
| **waiting** | Not enough boots since the change. It tells you how many are still needed. |
| **no baseline** | There were no timed boots before the change, so there's nothing to compare against. |
| **no data** | No boot timings recorded at all yet. |

"Waiting" is the one you'll see most at first, and it's a good sign. It means yuma is being careful.

### Step 5: Estimate versus reality

If the entries involved are still in your startup list, yuma also shows its **old estimate** alongside the measured result: *"estimated 3.0 s saved; measured -10 s."* Over time that comparison tells you how much to believe the guesses, which is the whole reason I built this.

---

## 10. A worked example with real-looking numbers

Let's walk through a made-up but realistic case, so you can see every moving part.

**Monday.** You've had the probe installed for a week. Your timed boots (settle time after sign-in):

```text
Mon  Tue  Wed  Thu  Fri
62s  58s  64s  60s  61s      <- 5 boots, median 61 s, spread 6 s
```

**Saturday morning.** You open the dashboard and disable the chat client, the game launcher and a printer helper in one go. yuma logs it as one batch.

**Sunday to Wednesday.** You carry on as normal:

```text
Sun  Mon  Tue  Wed
44s  41s  47s  43s           <- 4 boots after, median 43.5 s, spread 6 s
```

**What yuma computes:**

```text
before median = 61.0 s     (5 boots, spread 6 s)
after  median = 43.5 s     (4 boots, spread 6 s)
delta         = -17.5 s
noise         = max(2, 6/2, 6/2) = 3.0 s

-17.5 is far more negative than -3.0   =>   verdict: FASTER
```

On the CLI that looks like:

```text
10-03 09:12 Chat off, Game Launcher off, Printer Helper off: 61s -> 43.5s (-17.5s,
4 boots after vs 5 before) (estimated +4.1s saved)
```

Look at that last bit. yuma had *estimated* 4.1 seconds, and the real change was 17.5. That tells me my old guesses were far too low for this machine (probably the launcher hammering the disk). That feedback loop is gold.

**Now the unlucky alternative.** Suppose the after-boots had been 58, 66, 59:

```text
before median = 61.0 s  (spread 6 s)
after  median = 59.0 s  (spread 8 s)
delta = -2.0 s
noise = max(2, 3, 4) = 4.0 s

-2.0 is inside +/-4.0    =>   verdict: NO CLEAR CHANGE
```

Same disabling, but the boots didn't separate from the noise, so yuma won't pretend. It says: *no clear change (-2s is within the normal ±4s variation).* That's the right answer, and it's a very different experience from a tool that would have cheerfully announced "saved 2 seconds!"

---

## 11. Where it shows up: CLI and dashboard

### The command line

Three new commands:

```text
yuma startup boots               recorded boots: settle time, total boot, apps on
    --limit N
    --json

yuma startup effect              before/after verdict for each batch of changes
    --json

yuma startup probe [action]      run | install | remove | status
    --quiet                      no output (used by the logon task)
```

A taste of `yuma startup boots`:

```text
              Boots (settle time after sign-in, source: probe)
+--------------+--------+------------+------------+---------+--------+
| Booted       | Settle | Total boot | Desktop at | Apps on | Source |
+--------------+--------+------------+------------+---------+--------+
| 10-07 08:02  | 43s    | -          | 41s        | 28      | probe  |
| 10-06 07:55  | 47s    | -          | 38s        | 28      | probe  |
| 10-04 09:12  | 41s    | -          | 44s        | 28      | probe  |
| 10-03 08:20  | 64s    | -          | 40s        | 51      | probe  |
+--------------+--------+------------+------------+---------+--------+
Median of last 5: 43s; the 5 before that: 61s.
```

You can literally see the "Apps on" column drop from 51 to 28 at the moment the settle time drops from 64 to 41.

### The dashboard

The startup page gained a **Boot time** section with a small bar chart of recent boots (hover a bar for the date, the seconds and how many apps were on) and the plain-language verdicts below it:

```text
+------------------------------------------------------------------------+
| Boot time   settle time after sign-in (probe), last 5: median 43 s     |
|                                                  (before: 61 s)        |
|                                                                        |
|   ##                                                                   |
|   ##  ##  ##                                                           |
|   ##  ##  ##  ##                                                       |
|   ##  ##  ##  ##  ##  ##  ##  ##  ##  ##                              |
|  -------------------------------------------------------------        |
|   old ----------------------------------------------------> recent     |
|                                                                        |
|  10/3/2026  Chat off, Game Launcher off, Printer Helper off:           |
|             61s -> 43.5s (-17.5s, 4 boots after vs 5 before)           |
|             (estimated -4.1 s)                                         |
+------------------------------------------------------------------------+
```

*(A sketch of the layout; the real section is live HTML. Verdicts are coloured: green for faster, red for slower, amber for unclear.)*

The impact column in the main table also changed to show where each number came from, with `~` for guesses and a source name for real ones.

As with everything on the dashboard, the page only uses `textContent` to draw data, so a hostile startup entry name can't inject code, and none of the new endpoints can change your machine.

---

## 12. Installing the probe, and what it touches

For the probe to time *every* sign-in, it has to run automatically. That means a scheduled task, and I want to be very clear about what that does, because adding things to startup is precisely the thing yuma exists to help you question.

```text
yuma startup probe install      # adds the task
yuma startup probe status       # shows whether it's installed
yuma startup probe remove       # removes it completely
```

What the install creates:

| Property | Value |
|----------|-------|
| **Where** | Task Scheduler, folder `\yuma\`, name `yuma boot probe` |
| **Who it runs as** | You, at limited privilege. **No administrator rights needed.** |
| **When** | 20 seconds after you sign in |
| **What it runs** | `pythonw.exe -m yuma startup probe run --quiet` (windowless) |
| **How long** | Stops after 10 minutes at most; it normally takes under two |
| **Battery** | Allowed on battery, won't be killed when you unplug |

A few design choices worth explaining:

- **It's opt-in.** Nothing is installed unless you run `install`. Even asking me to ship this feature didn't give me the right to add a task to your machine. That's yours to decide.
- **No elevation.** It only reads process stats and writes to yuma's own database, so it never needs admin.
- **It shows up in yuma's own list**, labelled as part of yuma and treated as "keep," so the suggestions engine will never tell you to disable the thing that's measuring your boots.
- **Safe against injection.** The task's folder, name, program path and user name are passed to PowerShell through environment variables, never glued into the command text. (Same technique as the scheduled-task toggles from the first feature.)
- **Fully removable.** `probe remove` unregisters it, leaving only the boot records already in the database (which you can ignore or leave).

If you'd rather not install a task, you still get timing whenever `yuma watch` or `yuma serve` happens to start within two minutes of sign-in, and you can run `yuma startup probe` by hand right after logging in.

---

## 13. How we tested time itself

Testing something that waits, polls and reads the system clock is notoriously painful. A naive test would literally sleep for minutes. Here's how we avoided that, and what we checked.

### Injectable everything

The settle routine doesn't call the real clock, CPU meter or disk meter. It receives them as parameters. In production those are real; in tests they're a **fake clock** where "sleeping" simply advances a number:

```mermaid
flowchart LR
    subgraph Prod["In real use"]
        M1[measure_settle] --> RC[real clock + psutil CPU/disk]
    end
    subgraph Test["In tests"]
        M2[measure_settle] --> FC["fake clock\nsleep() = add one second\ncpu() = scripted values"]
    end
```

A full five-minute probe runs in a fraction of a millisecond, deterministically.

### What the 24 new tests cover

| Area | What we proved |
|------|----------------|
| **Settle rule** | Reports when quiet *began*, not when it was confirmed; a busy disk alone counts as busy; a timeout is capped; a burst after a quiet spell restarts the quiet window |
| **Boot database** | Two sources describing the same boot merge into one row; later data never erases earlier data; the configuration "as first seen" is preserved; boots hours apart stay separate |
| **Windows log** | Events are parsed and stored; the boot start is derived correctly; ingestion is rate-limited; a missing log is quietly empty, not an error |
| **The probe** | Records settle time *and* per-app cost; refuses when too late; only runs once per boot; does nothing without a desktop session |
| **Impact sources** | Boot log beats measurement beats guess; each item is labelled with where its number came from |
| **Verdicts** | faster, slower, unclear, waiting, no baseline; batching; net-zero batches ignored; neighbouring-batch windows; dry runs and failures excluded; estimate carried alongside |
| **Real flow** | A real `toggle` call produces a log entry that the verdict engine picks up |
| **Logon task** | Install, remove and status pass values through environment variables, and the task name never appears in the command text |
| **Dashboard** | The API view includes the boot summary |

Two bugs were my own *test* mistakes, which I'll own up to because they're instructive:

1. I expected a boot's start time to be off by the wrong number of seconds (60,000 ms is 60 seconds, not 600). The code was right; my arithmetic was wrong.
2. Two fake boots I created were only 10 and 20 seconds apart, so the database correctly treated them as *the same boot* and merged them. The code was right again; real boots are hours apart. I spaced them out.

The merge-nearby-boots behaviour isn't a quirk. It's deliberate, so the Windows log's version of a boot and yuma's own probe's version don't get double-counted.

The whole suite now stands at **153 passing tests** (129 before this feature, plus 24).

---

## 14. What we saw on a real machine

As with the first feature, I ran only read-only checks on a real machine, and I did **not** install the probe task without being asked.

| Check | Result |
|-------|--------|
| Windows boot diagnostics (events 100 and 101) | **0 events**, not logged on this machine |
| `yuma startup boots` | Correctly said no timings yet and explained how to get them |
| `yuma startup effect` | "No startup changes logged yet" (honest) |
| `yuma startup probe status` | "not installed" |
| `yuma startup probe` run mid-session | Correctly refused: it started tens of thousands of seconds after the desktop appeared, "too late to time this boot" |
| Desktop-appeared offset | About **7 minutes** after power-on (me away from the keyboard) |

That first row is the single most important finding of the session. If I had built *only* the "read Windows' boot log" path, the feature would have shipped and shown nothing on the very first machine I tried it on. Building the probe wasn't gold-plating; it was the difference between a feature that works and one that doesn't.

And the seven-minute desktop delay is a nice live demonstration of why "settle time after the desktop appears" beats "total boot time." My total would have said 7+ minutes and been entirely about me.

---

## 15. Honest limits

I'd rather you hear this from me than discover it:

1. **Nothing is measured until the probe runs at boot.** A fresh install has no data. Verdicts need about two boots on each side of a change, so the first one takes a few days of normal use.
2. **The probe has a floor of about 20 seconds,** because it starts 20 seconds after sign-in. If a machine settles faster than that, the settle time can't be lower than the delay. This doesn't hurt comparisons, since every boot has the same floor, but it means the absolute number isn't "pure."
3. **The cost conversion is a model.** Turning CPU seconds and disk MB into milliseconds assumes a 100 MB/s disk and ignores multi-core overlap. That's why the dashboard shows both the estimate and the measured result side by side.
4. **Noise is real.** A Windows update, an antivirus scan or a sleepy network can make a boot slow regardless of your startup apps. The noise margin handles ordinary wobble, but one terrible boot will still muddy a small sample. More boots, better answers.
5. **Fast Startup blurs what "a boot" is.** Windows' hybrid shutdown can make a "restart" different from a cold boot. yuma times whatever happens at sign-in, but the two situations can behave differently.
6. **Configuration is recorded "as first seen."** If you change a startup entry through Task Manager (which yuma doesn't see) between two probes, yuma can't attribute the change. Changes made through yuma are logged precisely.
7. **It measures settle time, not "snappiness."** A machine can be quiet but still feel slow for reasons unrelated to startup.

None of these break the feature. They're the edges of what a local, no-special-privileges tool can honestly claim.

---

## 16. Try it yourself

All commands assume you're in the project folder.

**Start collecting data (once):**

```text
yuma startup probe install
yuma startup probe status
```

Then just use your computer normally. Each sign-in adds a row.

**Look at what's been recorded:**

```text
yuma startup boots
yuma startup boots --json
```

**Make a change, then check back in a few days:**

```text
yuma startup disable spotify --dry-run
yuma startup disable spotify
...a few reboots later...
yuma startup effect
```

**See measured costs in the list:**

```text
yuma startup list
```

Look at the Impact column: values like `high (2.6 s, measured)` are real; values with `~` are still guesses (they appear for programs the probe hasn't seen yet).

**Use the dashboard:**

```text
yuma serve
```

Open the startup page and scroll to **Boot time**.

**Timing without installing anything:**

```text
yuma startup probe          # run it by hand, right after you sign in
```

(If you run it too late it will tell you so rather than record a bad number.)

**Remove the task whenever you like:**

```text
yuma startup probe remove
```

---

## 17. What's next

Ideas I'd like to explore, and would love your input on:

- **A guided "try it for a week" mode.** One command that disables a candidate group, tracks the next several boots, and reports the verdict, so you don't have to remember to check.
- **Calibration.** Use the estimate-versus-measured history on your own machine to *correct* future estimates (for example, learning your disk is slower than 100 MB/s).
- **Delayed start instead of disable.** Measured costs make it possible to say "this app is expensive but you use it; launch it 90 seconds after sign-in instead."
- **Cold boot versus Fast Startup awareness.** Tag each boot so the two aren't compared as if they were the same thing.
- **Shareable results.** Anonymous, opt-in summaries ("disabling X saved a median of N seconds") so the whole community can see which apps really are the heavy ones.
- **Better noise handling.** A proper confidence interval rather than a simple spread, once there's enough data to justify it.

If you have a machine with the Windows boot log turned on, I especially want to hear how the probe's numbers compare with Windows' own. That comparison would tell me how good the probe really is.

---

## Closing thoughts

The first feature gave yuma the power to *change* your startup. This one gave it the discipline to **check its own work.**

The design principles that guided it:

- **Measure what you can feel.** Settle time after the desktop appears, not a total that includes your coffee break.
- **Prefer real data, label the rest.** Boot log, then measured, then a clearly-marked guess.
- **Be suspicious of single samples.** Medians, windows, and a noise margin, so luck doesn't get mistaken for results.
- **Say "I don't know yet" out loud.** Waiting, no baseline and no clear change are all honest answers, and they're better than a confident wrong one.
- **Ask before touching the machine.** The probe is opt-in, unprivileged and completely removable.

Software that claims to speed up your computer has a long history of overpromising. I'd like yuma to be the one that shows you the stopwatch.

If you try it, tell me what your numbers look like, what surprised you and what the estimates got badly wrong. That feedback is exactly what makes the next version better.

Thanks for reading, and may your boots be short.

*Built in this session and committed as `1e6d1a7`: "feat: boot timing - logon probe, measured impact, before/after verdicts".*
