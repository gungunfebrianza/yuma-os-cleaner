"""`yuma startup ...`: list, enable, disable, undo, profiles and suggestions for startup apps."""
import json
from datetime import datetime

import typer
from yuma.out import LazyConsole as Console
from yuma.out import Table

from yuma import complete, out

app = typer.Typer(help="Startup apps: see what runs at sign-in or boot, and turn it off or on (reversible).")
console = Console()
IMPACT_STYLE = {"high": "red", "medium": "yellow", "low": "green", "unknown": "dim"}


def _ops():
    """Lazy-load Windows startup/bootperf modules so Linux/macOS CLI startup stays fast."""
    from yuma import bootperf, startup, startup_ops
    from yuma.store import Store
    return bootperf, startup, startup_ops, Store


@app.callback()
def _windows_only() -> None:
    """Startup apps live in the registry, Startup folders, services and scheduled tasks: Windows."""
    from yuma.platforms import require

    require("Windows", "yuma startup")


def _load(store, fast: bool = False, system: bool = False, track: bool = False):
    _bp, st, ops, _Store = _ops()
    b = st.WinBackend()
    if fast:
        return b, st.scan(b, include_system=system, yuma_touched=store.startup_touched_services(), deep=False)
    with console.status("Scanning startup entries (signatures and boot log take a few seconds)..."):
        return b, ops.scan_with_history(store, b, track=track, include_system=system)


def _pick(items, wanted: str):
    """Exact key, else exact name, else every case-insensitive key/name substring match."""
    w = wanted.lower()
    for match in (lambda i: i.key == w, lambda i: i.name.lower() == w):
        hits = [i for i in items if match(i)]
        if hits:
            return hits
    return [i for i in items if w in i.key or w in i.name.lower()]


def _one(items, wanted: str):
    hits = _pick(items, wanted)
    if len(hits) == 1:
        return hits[0]
    if not hits:
        console.print(f"[red]No startup entry matches '{wanted}'.[/red] See `yuma startup list`.")
    else:
        console.print(f"[red]'{wanted}' matches {len(hits)} entries, use the full key:[/red]")
        for h in hits[:10]:
            console.print(f"  {h.key}")
    raise typer.Exit(1)


def _print_results(results) -> bool:
    bad = False
    for r in results:
        color = "green" if r.ok else "red"
        console.print(f"[{color}]{r.status}[/{color}] {r.message}")
        bad = bad or not r.ok
    return bad


@app.command("list")
def list_cmd(
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output"),
    source: str = typer.Option("", "--source", help="run, folder, task, service, uwp, ..."),
    only: str = typer.Option("", "--only", help="enabled | disabled | suspicious | dead | optional"),
    fast: bool = typer.Option(False, "--fast", help="Skip signatures, boot log and process checks"),
    system: bool = typer.Option(False, "--system", help="Include built-in Windows scheduled tasks"),
):
    """Everything that starts by itself, with publisher, impact and a keep/optional verdict."""
    _bp, st, _ops_m, Store = _ops()
    store = Store()
    try:
        _, items = _load(store, fast, system)
    finally:
        store.close()
    if source:
        items = [i for i in items if i.source == source]
    flt = {"enabled": lambda i: i.enabled, "disabled": lambda i: not i.enabled, "suspicious": lambda i: i.suspicious,
           "dead": lambda i: i.dead, "optional": lambda i: i.verdict == "optional"}
    if only:
        if only not in flt:
            console.print(f"[red]--only must be one of {', '.join(flt)}[/red]")
            raise typer.Exit(1)
        items = [i for i in items if flt[only](i)]
    if as_json:
        print(json.dumps({"cost": st.boot_cost(items), "items": [i.to_dict() for i in items]}, indent=2))
        return
    t = Table(title="Startup entries")
    for col in ("State", "Name", "Source", "Publisher", "Impact", "Verdict", "Notes"):
        t.add_column(col, overflow="fold")
    for i in items:
        notes = [*(["[red]" + s + "[/red]" for s in i.suspicious]), *(["[red]broken[/red]"] if i.dead else []),
                 *(["admin"] if i.needs_admin and i.can_toggle else []), *(["protected"] if i.protected else []),
                 *(["inspect only"] if not i.can_toggle else [])]
        t.add_row("[green]on[/green]" if i.enabled else "[dim]off[/dim]", i.name, f"{i.source}/{i.scope}",
                  i.publisher or ("unsigned" if i.signed is False else "-"),
                  f"[{IMPACT_STYLE[i.impact]}]{i.impact}[/{IMPACT_STYLE[i.impact]}]", i.verdict, ", ".join(notes))
    console.print(t)
    c = st.boot_cost(items)
    console.print(f"{c['enabled']} enabled, ~{c['est_seconds']:g}s estimated boot delay, {c['high']} high impact, "
                  f"{c['suspicious']} flagged, {c['dead']} broken. Key = `source|scope|name`; "
                  f"a name or part of it also works.")


def _change(names: list[str], enabled: bool, dry_run: bool, force: bool, yes: bool) -> None:
    _bp, _st, ops, Store = _ops()
    store = Store()
    try:
        b, items = _load(store, fast=True)
        picked = [_one(items, n) for n in names]
        if not dry_run and not yes:
            for it in picked:
                console.print(f"  {it.name} ({it.source}, {it.scope}) -> {'enable' if enabled else 'disable'}")
            if not out.confirm(f"{'Enable' if enabled else 'Disable'} {len(picked)} entr{'y' if len(picked) == 1 else 'ies'}? "
                                 f"(`yuma startup undo` reverts)"):
                raise typer.Exit(0)
        bad = _print_results([ops.toggle(store, b, it, enabled, dry_run=dry_run, force=force) for it in picked])
    finally:
        store.close()
    if bad:
        raise typer.Exit(1)


@app.command("disable")
def disable_cmd(names: list[str] = typer.Argument(..., help="Entry key or name (repeatable)",
                                                  autocompletion=complete.startup_names),
                dry_run: bool = typer.Option(False, "--dry-run"),
                force: bool = typer.Option(False, "--force", help="Also allow protected entries"),
                yes: bool = typer.Option(False, "--yes", "-y")):
    """Turn startup entries off. Nothing is deleted; `enable` or `undo` brings them back."""
    _change(names, False, dry_run, force, yes)


@app.command("enable")
def enable_cmd(names: list[str] = typer.Argument(..., help="Entry key or name (repeatable)",
                                                 autocompletion=complete.startup_names),
               dry_run: bool = typer.Option(False, "--dry-run"),
               yes: bool = typer.Option(False, "--yes", "-y")):
    """Turn startup entries back on."""
    _change(names, True, dry_run, False, yes)


@app.command("undo")
def undo_cmd(count: int = typer.Argument(1, min=1, help="How many recent changes to revert"),
             dry_run: bool = typer.Option(False, "--dry-run")):
    """Revert the last change(s) made through yuma."""
    _bp, _st, ops, Store = _ops()
    store = Store()
    try:
        b, items = _load(store, fast=True)
        results = ops.undo(store, b, items, count, dry_run=dry_run)
        if not results:
            console.print("Nothing to undo.")
            return
        if _print_results(results):
            raise typer.Exit(1)
    finally:
        store.close()


@app.command("log")
def log_cmd(limit: int = typer.Option(20, "--limit")):
    """Recent startup changes made through yuma."""
    _bp, _st, _ops_m, Store = _ops()
    store = Store()
    try:
        rows = store.startup_log(limit)
    finally:
        store.close()
    t = Table(title="Startup change log")
    for col in ("When", "Action", "Name", "Source", "Result", "Via"):
        t.add_column(col)
    for r in rows:
        if r["dry_run"]:
            res = "dry-run"
        elif r["undone"]:
            res = "undone"
        elif (r.get("detail") or "") == "pending":
            res = "pending (incomplete)"
        elif r["ok"]:
            res = "ok"
        else:
            res = "FAILED " + (r["detail"] or "")
        t.add_row(datetime.fromtimestamp(r["ts"]).strftime("%m-%d %H:%M"), r["action"], r["name"], r["source"], res, r["via"] or "")
    console.print(t if rows else "No changes logged yet.")


@app.command("suggest")
def suggest_cmd(apply: bool = typer.Option(False, "--apply", help="Disable the suggested entries (asks first)"),
                broken_only: bool = typer.Option(False, "--broken-only", help="With --apply: only entries whose target is missing"),
                yes: bool = typer.Option(False, "--yes", "-y")):
    """What is worth turning off: broken, suspicious, never-seen, heavy or optional entries."""
    _bp, _st, ops, Store = _ops()
    store = Store()
    try:
        b, items = _load(store)
        sugg = [s for s in ops.suggestions(items) if not broken_only or s["rank"] == 0]
        if not sugg:
            console.print("Nothing to suggest.")
            return
        t = Table(title="Suggestions")
        t.add_column("Name")
        t.add_column("Why", overflow="fold")
        for s in sugg:
            t.add_row(s["name"], s["why"])
        console.print(t)
        if not apply:
            console.print("[dim]Add --apply to turn these off (reversible with `yuma startup undo`).[/dim]")
            return
        if not yes and not out.confirm(f"Disable {len(sugg)} entr{'y' if len(sugg) == 1 else 'ies'}?"):
            return
        by_key = {i.key: i for i in items}
        _print_results([ops.toggle(store, b, by_key[s["key"]], False) for s in sugg])
    finally:
        store.close()


@app.command("profile")
def profile_cmd(action: str = typer.Argument(..., help="list | save | apply | delete"),
                name: str = typer.Argument("", help="Profile name"),
                dry_run: bool = typer.Option(False, "--dry-run"),
                yes: bool = typer.Option(False, "--yes", "-y")):
    """Named sets of on/off states. Built in: minimal, gaming, work. `save` records the current state."""
    _bp, _st, ops, Store = _ops()
    if action == "list":
        t = Table(title="Startup profiles")
        t.add_column("Name")
        t.add_column("What")
        for n in ops.profile_names():
            custom = ops.load_profiles().get(n)
            t.add_row(n, ops.BUILTIN_PROFILES.get(n) or f"saved: {len(custom['enabled'])} on, {len(custom['disabled'])} off")
        console.print(t)
        return
    if not name:
        console.print("[red]Give a profile name.[/red]")
        raise typer.Exit(1)
    if action == "delete":
        console.print("deleted" if ops.delete_profile(name) else f"[red]no saved profile '{name}'[/red]")
        return
    store = Store()
    try:
        b, items = _load(store, fast=action == "apply")
        if action == "save":
            if name in ops.BUILTIN_PROFILES:
                console.print("[red]That name is built in. Pick another.[/red]")
                raise typer.Exit(1)
            prof = ops.save_profile(name, items)
            console.print(f"Saved '{name}': {len(prof['enabled'])} on, {len(prof['disabled'])} off.")
        elif action == "apply":
            if name not in ops.profile_names():
                console.print(f"[red]Unknown profile '{name}'.[/red] See `yuma startup profile list`.")
                raise typer.Exit(1)
            plan = ops.plan_profile(name, items)
            if not plan:
                console.print("Already matches this profile.")
                return
            for it, want in plan:
                console.print(f"  {'enable ' if want else 'disable'} {it.name}")
            if not dry_run and not yes and not out.confirm(f"Apply '{name}' ({len(plan)} change(s))?"):
                return
            if _print_results(ops.apply_profile(store, b, items, name, dry_run=dry_run)):
                raise typer.Exit(1)
        else:
            console.print("[red]action must be list, save, apply or delete[/red]")
            raise typer.Exit(1)
    finally:
        store.close()


def _secs(v) -> str:
    return "-" if v is None else f"{v:g}s"


@app.command("boots")
def boots_cmd(limit: int = typer.Option(15, "--limit"),
              diff: bool = typer.Option(False, "--diff", help="Compare latest boot against fastest recent baseline"),
              as_json: bool = typer.Option(False, "--json", help="Machine-readable output")):
    """Recorded boot times, newest first, and how many startup apps were on for each."""
    bootperf, st, _ops_m, Store = _ops()
    store = Store()
    try:
        bootperf.ingest_windows(store, st.WinBackend(), force=True)
        raw_boots = store.boots(max(limit, 20))
        data = bootperf.summary(store, limit=limit)
        boot_diff = bootperf.diff_boots(raw_boots) if diff else None
    finally:
        store.close()
    if diff:
        data["diff"] = boot_diff
    if as_json:
        print(json.dumps(data, indent=2))
        return
    if not data["boots"]:
        console.print("No boot timings yet. Windows did not log any here. Run `yuma startup probe install` so yuma "
                      "times every sign-in, or `yuma startup probe` right after signing in.")
        return
    t = Table(title=f"Boots (settle time after sign-in, source: {data['metric'] or 'none'})")
    for col in ("Booted", "Settle", "Total boot", "Desktop at", "Apps on", "Source"):
        t.add_column(col)
    for r in data["boots"]:
        t.add_row(datetime.fromtimestamp(r["boot_start"]).strftime("%m-%d %H:%M"), _secs(r["value_s"]),
                  _secs(r["total_s"]), _secs(r["desktop_s"]), str(r["enabled"] if r["enabled"] is not None else "-"),
                  (r["source"] or "-") + ("" if r["settled"] in (None, 1) else " (timed out)"))
    console.print(t)
    rec, old = data["recent"], data["older"]
    if rec["n"] and old["n"]:
        console.print(f"Median of last {rec['n']}: {rec['median']:g}s; the {old['n']} before that: {old['median']:g}s.")
    if diff:
        if not boot_diff:
            console.print("[dim]Need at least 2 measured boots to compute a diff.[/dim]")
        else:
            sign = "+" if boot_diff["delta_s"] > 0 else ""
            console.print(f"[bold]Boot diff:[/bold] latest {boot_diff['latest_s']}s vs fastest recent "
                          f"{boot_diff['fastest_s']}s ({sign}{boot_diff['delta_s']}s)")
            if boot_diff["added"]:
                console.print(f"  [yellow]Added since fastest boot:[/yellow] {', '.join(boot_diff['added'][:10])}")
            if boot_diff["removed"]:
                console.print(f"  [green]Removed since fastest boot:[/green] {', '.join(boot_diff['removed'][:10])}")


@app.command("effect")
def effect_cmd(as_json: bool = typer.Option(False, "--json", help="Machine-readable output")):
    """Did turning things off make boots faster? Compares boots before and after each change."""
    bootperf, _st, _ops_m, Store = _ops()
    store = Store()
    try:
        _, items = _load(store, fast=True)
        effs = bootperf.effects(store, items=items)
    finally:
        store.close()
    if as_json:
        print(json.dumps(effs, indent=2))
        return
    if not effs:
        console.print("No startup changes logged yet.")
        return
    colors = {"faster": "green", "slower": "red", "unclear": "yellow"}
    for e in effs:
        when = datetime.fromtimestamp(e["ts"]).strftime("%m-%d %H:%M")
        c = colors.get(e["verdict"], "dim")
        est = f" (estimated {e['estimated_s']:+g}s saved)" if e["estimated_s"] else ""
        console.print(f"[dim]{when}[/dim] [{c}]{bootperf.describe(e)}[/{c}]{est}")
    console.print("[dim]Boot times vary run to run; a verdict needs a few boots on each side.[/dim]")


@app.command("probe")
def probe_cmd(action: str = typer.Argument("run", help="run | install | remove | status"),
              quiet: bool = typer.Option(False, "--quiet", help="No output (for the logon task)")):
    """Time how long this PC takes to settle after sign-in. `install` makes that happen at every sign-in."""
    bootperf, st, _ops_m, Store = _ops()
    b = st.WinBackend()
    if action in ("install", "remove", "status"):
        try:
            console.print(bootperf.probe_task(b, action))
        except Exception as e:  # noqa: BLE001
            console.print(f"[red]{action} failed: {e}[/red]")
            raise typer.Exit(1)
        return
    if action != "run":
        console.print("[red]action must be run, install, remove or status[/red]")
        raise typer.Exit(1)
    store = Store()
    try:
        if quiet:
            res = bootperf.probe(store, b)
        else:
            with console.status("Waiting for the machine to settle (up to 5 minutes)..."):
                res = bootperf.probe(store, b)
    finally:
        store.close()
    if quiet:
        return
    msg = {"settled": "Settled {settle_s:g}s after the desktop appeared; {observed} startup programs measured.",
           "timeout": "Still busy after {settle_s:g}s; recorded as a timeout.",
           "late": "Started {late_s}s after the desktop appeared, too late to time this boot. Use `probe install`.",
           "already": "This boot was already timed ({settle_s:g}s).",
           "no-desktop": "No desktop session found, nothing to time."}[res["status"]]
    console.print(msg.format(**res))
