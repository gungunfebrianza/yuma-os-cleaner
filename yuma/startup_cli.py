"""`yuma startup ...`: list, enable, disable, undo, profiles and suggestions for startup apps."""
import json
from datetime import datetime

import typer
from rich.console import Console
from rich.table import Table

from yuma.startup import WinBackend, boot_cost
from yuma.startup_ops import (BUILTIN_PROFILES, apply_profile, delete_profile, load_profiles, plan_profile,
                              profile_names, save_profile, scan_with_history, suggestions, toggle, undo)
from yuma.store import Store

app = typer.Typer(help="Startup apps: see what runs at sign-in or boot, and turn it off or on (reversible).")
console = Console()
IMPACT_STYLE = {"high": "red", "medium": "yellow", "low": "green", "unknown": "dim"}


def _load(store: Store, fast: bool = False, system: bool = False, track: bool = False):
    from yuma.startup import scan
    b = WinBackend()
    if fast:
        return b, scan(b, include_system=system, yuma_touched=store.startup_touched_services(), deep=False)
    with console.status("Scanning startup entries (signatures and boot log take a few seconds)..."):
        return b, scan_with_history(store, b, track=track, include_system=system)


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
        print(json.dumps({"cost": boot_cost(items), "items": [i.to_dict() for i in items]}, indent=2))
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
    c = boot_cost(items)
    console.print(f"{c['enabled']} enabled, ~{c['est_seconds']:g}s estimated boot delay, {c['high']} high impact, "
                  f"{c['suspicious']} flagged, {c['dead']} broken. Key = `source|scope|name`; "
                  f"a name or part of it also works.")


def _change(names: list[str], enabled: bool, dry_run: bool, force: bool, yes: bool) -> None:
    store = Store()
    try:
        b, items = _load(store, fast=True)
        picked = [_one(items, n) for n in names]
        if not dry_run and not yes:
            for it in picked:
                console.print(f"  {it.name} ({it.source}, {it.scope}) -> {'enable' if enabled else 'disable'}")
            if not typer.confirm(f"{'Enable' if enabled else 'Disable'} {len(picked)} entr{'y' if len(picked) == 1 else 'ies'}? "
                                 f"(`yuma startup undo` reverts)"):
                raise typer.Exit(0)
        bad = _print_results([toggle(store, b, it, enabled, dry_run=dry_run, force=force) for it in picked])
    finally:
        store.close()
    if bad:
        raise typer.Exit(1)


@app.command("disable")
def disable_cmd(names: list[str] = typer.Argument(..., help="Entry key or name (repeatable)"),
                dry_run: bool = typer.Option(False, "--dry-run"),
                force: bool = typer.Option(False, "--force", help="Also allow protected entries"),
                yes: bool = typer.Option(False, "--yes", "-y")):
    """Turn startup entries off. Nothing is deleted; `enable` or `undo` brings them back."""
    _change(names, False, dry_run, force, yes)


@app.command("enable")
def enable_cmd(names: list[str] = typer.Argument(..., help="Entry key or name (repeatable)"),
               dry_run: bool = typer.Option(False, "--dry-run"),
               yes: bool = typer.Option(False, "--yes", "-y")):
    """Turn startup entries back on."""
    _change(names, True, dry_run, False, yes)


@app.command("undo")
def undo_cmd(count: int = typer.Argument(1, min=1, help="How many recent changes to revert"),
             dry_run: bool = typer.Option(False, "--dry-run")):
    """Revert the last change(s) made through yuma."""
    store = Store()
    try:
        b, items = _load(store, fast=True)
        results = undo(store, b, items, count, dry_run=dry_run)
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
    store = Store()
    try:
        rows = store.startup_log(limit)
    finally:
        store.close()
    t = Table(title="Startup change log")
    for col in ("When", "Action", "Name", "Source", "Result", "Via"):
        t.add_column(col)
    for r in rows:
        res = "dry-run" if r["dry_run"] else ("undone" if r["undone"] else "ok" if r["ok"] else "FAILED " + (r["detail"] or ""))
        t.add_row(datetime.fromtimestamp(r["ts"]).strftime("%m-%d %H:%M"), r["action"], r["name"], r["source"], res, r["via"] or "")
    console.print(t if rows else "No changes logged yet.")


@app.command("suggest")
def suggest_cmd(apply: bool = typer.Option(False, "--apply", help="Disable the suggested entries (asks first)"),
                broken_only: bool = typer.Option(False, "--broken-only", help="With --apply: only entries whose target is missing"),
                yes: bool = typer.Option(False, "--yes", "-y")):
    """What is worth turning off: broken, suspicious, never-seen, heavy or optional entries."""
    store = Store()
    try:
        b, items = _load(store)
        sugg = [s for s in suggestions(items) if not broken_only or s["rank"] == 0]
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
        if not yes and not typer.confirm(f"Disable {len(sugg)} entr{'y' if len(sugg) == 1 else 'ies'}?"):
            return
        by_key = {i.key: i for i in items}
        _print_results([toggle(store, b, by_key[s["key"]], False) for s in sugg])
    finally:
        store.close()


@app.command("profile")
def profile_cmd(action: str = typer.Argument(..., help="list | save | apply | delete"),
                name: str = typer.Argument("", help="Profile name"),
                dry_run: bool = typer.Option(False, "--dry-run"),
                yes: bool = typer.Option(False, "--yes", "-y")):
    """Named sets of on/off states. Built in: minimal, gaming, work. `save` records the current state."""
    if action == "list":
        t = Table(title="Startup profiles")
        t.add_column("Name")
        t.add_column("What")
        for n in profile_names():
            custom = load_profiles().get(n)
            t.add_row(n, BUILTIN_PROFILES.get(n) or f"saved: {len(custom['enabled'])} on, {len(custom['disabled'])} off")
        console.print(t)
        return
    if not name:
        console.print("[red]Give a profile name.[/red]")
        raise typer.Exit(1)
    if action == "delete":
        console.print("deleted" if delete_profile(name) else f"[red]no saved profile '{name}'[/red]")
        return
    store = Store()
    try:
        b, items = _load(store, fast=action == "apply")
        if action == "save":
            if name in BUILTIN_PROFILES:
                console.print("[red]That name is built in. Pick another.[/red]")
                raise typer.Exit(1)
            prof = save_profile(name, items)
            console.print(f"Saved '{name}': {len(prof['enabled'])} on, {len(prof['disabled'])} off.")
        elif action == "apply":
            if name not in profile_names():
                console.print(f"[red]Unknown profile '{name}'.[/red] See `yuma startup profile list`.")
                raise typer.Exit(1)
            plan = plan_profile(name, items)
            if not plan:
                console.print("Already matches this profile.")
                return
            for it, want in plan:
                console.print(f"  {'enable ' if want else 'disable'} {it.name}")
            if not dry_run and not yes and not typer.confirm(f"Apply '{name}' ({len(plan)} change(s))?"):
                return
            if _print_results(apply_profile(store, b, items, name, dry_run=dry_run)):
                raise typer.Exit(1)
        else:
            console.print("[red]action must be list, save, apply or delete[/red]")
            raise typer.Exit(1)
    finally:
        store.close()
