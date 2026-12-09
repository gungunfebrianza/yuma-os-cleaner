# yuma for agents

Run from the repo: `.venv/Scripts/yuma.exe` (Git Bash), `.venv\Scripts\yuma.exe` (PowerShell), or `.venv/bin/yuma` (macOS, Linux).
Add `--brief` for one line, `--json` for one object. Destructive commands need `--execute --yes`; without
`--yes` they exit 2 at once.

| Question | Command |
|---|---|
| Where did the space go? What can go now? | `yuma status --brief` |
| Free the system drive, safely | `yuma rescue --brief` (plan), then `yuma rescue --execute --yes --brief` |
| Which Claude Code sessions are big, in use, idle? | `yuma scratch --min-idle-hours 6 --json` |
| Remove one project's sessions | `yuma scratch --project amso --min-idle-hours 1 --execute --yes` |
| Big finished test/tool folders in temp | `yuma stale --idle-hours 6` |
| Rust `target`, `.next`, caches in a code folder | `yuma builds --path "D:\code" --no-temp` |
| What wrote to drive D: in the last 18 h? | `yuma recent --drive D: --hours 18 --brief` (slow unelevated) |
| Stop the system drive filling up | `yuma relocate` (plan), `yuma relocate --to D:\yuma-redirect --execute --yes` |
| Is the page file / hibernation file worth shrinking? | `yuma pagefile --brief`, `yuma hibernate --brief` |
| Old temp files (classic clean) | `yuma clean --min-age-days 1 --execute --yes --brief` |
| Package caches | `yuma caches --brief`, `--execute --yes` to clear |

Rules that hold everywhere:

- In use (a process has the newest files open, works inside, or names the path in its command line) is never
  removed. `--json` lists the processes under `users`.
- Sizes in JSON are bytes; times are Unix seconds.
- `yuma status` takes about a minute on a large temp (it walks it); `recent` without admin walks a whole drive
  and can take ten minutes: run it in the background.
- Nothing here touches the registry except `relocate --execute` (user variables, undo with `--undo`).
