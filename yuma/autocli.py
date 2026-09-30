"""CLI for the proactive side of yuma: snapshot, watch, policy, why, reap, run, forecast, digest."""
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from yuma.attribute import attribute, make_fix_prompt
from yuma.digest import build_digest, render_html, render_text
from yuma.families import family_of
from yuma.forecast import forecast_disk, temp_growth_per_day
from yuma.notify import toast
from yuma.paths import temp_roots
from yuma.policy import (PolicyError, is_paused, load_policy, pause, policy_path, resume, write_starter)
from yuma.procs import describe, find_orphans, group_cpu, kill_group, list_procs
from yuma.sandbox import run_sandboxed, sweep_stale
from yuma.snapshot import take_snapshot
from yuma.store import Store
from yuma.watch import tick

TASK_WATCH = "yuma-watch"
TASK_LOGON = "yuma-watch-logon"


def _hb(n: float) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def _ts(t: float) -> str:
    return datetime.fromtimestamp(t).strftime("%Y-%m-%d %H:%M")


def _policy(console: Console):
    try:
        return load_policy()
    except PolicyError as e:
        console.print(f"[red]Bad policy: {e}[/red]")
        raise typer.Exit(1)


def _pythonw() -> str:
    exe = Path(sys.executable)
    w = exe.with_name("pythonw.exe")
    return str(w if w.exists() else exe)


def _schtasks(args: list[str]) -> tuple[bool, str]:
    r = subprocess.run(["schtasks", *args], capture_output=True, text=True)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def register(app: typer.Typer, console: Console) -> None:
    @app.command()
    def snapshot(
        full: bool = typer.Option(True, "--full/--quick", help="--quick lists top-level entries only"),
        top: int = typer.Option(15, "--top"),
        save: bool = typer.Option(True, "--save/--no-save", help="Store in the history DB"),
    ):
        """Take a snapshot of temp grouped by family (who makes what)."""
        t0 = time.time()
        with console.status("Snapshotting temp..."):
            snap = take_snapshot(full=full)
        if save:
            Store().add_snapshot(snap)
        table = Table(title=f"temp by family ({'full' if full else 'quick'}, {time.time() - t0:.0f}s)")
        for col, right in (("Family", False), ("Entries", True), ("Files", True), ("Size", True), ("Newest", False)):
            table.add_column(col, justify="right" if right else "left")
        ranked = sorted(snap.families.values(), key=lambda f: (f.bytes, f.entries), reverse=True)
        for f in ranked[:top]:
            table.add_row(f.family, f"{f.entries:,}", f"{f.files:,}" if full else "-",
                          _hb(f.bytes) if full else "-", _ts(f.newest))
        console.print(table)
        console.print(f"{snap.total_entries:,} entries, {_hb(snap.total_bytes) if full else 'size n/a (quick)'}; "
                      f"disk free {_hb(snap.free_bytes)}")

    @app.command()
    def watch(
        once: bool = typer.Option(False, "--once", help="One tick, then exit (for Task Scheduler)"),
        dry_run: bool = typer.Option(False, "--dry-run", help="Decide and log, change nothing, no toasts"),
        now: bool = typer.Option(False, "--now", help="Manual trigger: act regardless of idle/min-gain, full snapshot"),
        logon: bool = typer.Option(False, "--logon", help="Mark this tick as a logon trigger"),
        interval: int = typer.Option(0, "--interval", help="Minutes between ticks (default: policy interval)"),
        notify: bool = typer.Option(True, "--notify/--no-notify"),
        install: bool = typer.Option(False, "--install", help="Register Task Scheduler jobs (every N min + at logon)"),
        uninstall: bool = typer.Option(False, "--uninstall", help="Remove the Task Scheduler jobs"),
    ):
        """Proactive loop: snapshot, detect leaks, alert, and act where policy allows."""
        pol = _policy(console)
        if uninstall:
            for name in (TASK_WATCH, TASK_LOGON):
                ok, msg = _schtasks(["/Delete", "/TN", name, "/F"])
                console.print(f"{name}: {'removed' if ok else msg}")
            return
        if install:
            mins = interval or pol.interval_minutes
            cmd = f'"{_pythonw()}" -m yuma watch --once'
            jobs = [(TASK_WATCH, ["/SC", "MINUTE", "/MO", str(mins)], cmd),
                    (TASK_LOGON, ["/SC", "ONLOGON"], cmd + " --logon")]
            for name, sched, tr in jobs:
                ok, msg = _schtasks(["/Create", "/TN", name, *sched, "/TR", tr, "/F"])
                console.print(f"{name}: {'registered' if ok else 'FAILED: ' + msg}")
            console.print("Stop everything with `yuma pause`, remove with `yuma watch --uninstall`.")
            return

        store = Store()

        def run_tick():
            rep = tick(pol, store, dry_run=dry_run, force=now, logon=logon,
                       notify=toast if notify else None)
            console.print(f"[dim]{datetime.now():%H:%M:%S}[/dim] {rep.snapshot.total_entries:,} entries, "
                          f"{'full' if rep.snapshot.full else 'quick'}, trigger={rep.trigger}, "
                          f"{len(rep.alerts)} alert(s), {len(rep.orphans)} orphan group(s), "
                          f"{_hb(rep.actions.bytes_freed) if rep.actions else '0 B'} freed")
            for a in rep.alerts:
                console.print(f"  [yellow]{a.message}[/yellow]")
            for s in rep.skipped:
                console.print(f"  [dim]{s}[/dim]")
            if rep.actions:
                for p in rep.actions.proposals:
                    console.print(f"  [dim]{p.mode} {p.name}: {p.files} files, {_hb(p.bytes)} [{p.status}] "
                                  f"{p.detail}[/dim]")
        if once:
            run_tick()
            return
        wait = (interval or pol.interval_minutes) * 60
        console.print(f"Watching every {wait // 60} min. Ctrl+C to stop. "
                      f"{'PAUSED: observe only. ' if is_paused() else ''}")
        try:
            while True:
                run_tick()
                time.sleep(wait)
        except KeyboardInterrupt:
            console.print("Stopped.")

    @app.command("policy")
    def policy_cmd(
        init: bool = typer.Option(False, "--init", help="Write a starter policy file"),
        force: bool = typer.Option(False, "--force", help="With --init: overwrite"),
    ):
        """Show the policy (which families yuma may act on), or write a starter file."""
        if init:
            try:
                console.print(f"Wrote {write_starter(force=force)}")
            except FileExistsError as e:
                console.print(f"[red]{e} exists. Use --force to overwrite.[/red]")
                raise typer.Exit(1)
            return
        pol = _policy(console)
        console.print(f"[dim]{policy_path()}{'' if policy_path().exists() else ' (missing: defaults, observe only)'}[/dim]")
        table = Table(title="rules (first match wins)")
        for c in ("Match", "Age (days)", "Mode", "Reap"):
            table.add_column(c)
        for r in pol.rules:
            table.add_row(r.match, f"{r.age_days:g}", r.mode, r.reap)
        console.print(table)
        console.print(f"cap {pol.max_gb_per_run:g} GB/run, quarantine kept {pol.keep_days} d, "
                      f"act when idle >= {pol.idle_minutes:g} min or free < {pol.low_disk_gb:g} GB. "
                      f"Kill switch: {'[red]PAUSED[/red]' if is_paused() else 'off'}")

    @app.command()
    def why(
        family: str = typer.Argument(..., help="Family or a real entry name, e.g. webscout-crv-tab-profile-65036"),
        prompt: bool = typer.Option(False, "--prompt", help="Print a ready-to-paste fix prompt for the owning repo"),
    ):
        """Attribute a family: when it started, how fast it grows, which processes hold it."""
        fam = family_of(family)
        att = attribute(fam, temp_roots(), list_procs())
        if not att.entries:
            console.print(f"[yellow]No entries of family {fam} in temp right now.[/yellow]")
            raise typer.Exit(1)
        console.print(f"[bold]{fam}[/bold]: {att.entries:,} entries, first {_ts(att.first_created)}, "
                      f"latest {_ts(att.last_created)}")
        console.print("new per day: " + ", ".join(f"{d} {n}" for d, n in list(att.per_day.items())[-10:]))
        console.print("holders:" + ("" if att.holders else " none running"))
        for h in att.holders:
            console.print(f"  {h}")
        if att.orphaned:
            console.print("[red]Orphaned: parent process is dead, nothing will clean these up.[/red]")
        if prompt:
            console.print("\n" + make_fix_prompt(att), markup=False, highlight=False)

    @app.command()
    def reap(
        execute: bool = typer.Option(False, "--execute", help="Kill the orphan process groups"),
        yes: bool = typer.Option(False, "--yes", "-y"),
        everything: bool = typer.Option(False, "--all", help="Include families without a policy rule"),
        grace: float = typer.Option(-1, "--grace-minutes", help="Only groups older than this (default: policy)"),
    ):
        """Find processes that hold temp dirs after their parent died. Kills only with --execute."""
        pol = _policy(console)
        roots = temp_roots()
        grace_s = (pol.reap_grace_minutes if grace < 0 else grace) * 60
        orphans = find_orphans(list_procs(), roots, time.time(), grace_s)
        if not everything:
            orphans = [o for o in orphans if (r := pol.rule_for(o.name)) and r.reap != "off"]
        if not orphans:
            console.print("No orphan process groups.")
            return
        for o in orphans:
            console.print(f"[bold]{o.name}[/bold]: {len(o.procs)} process(es), {o.age_s / 3600:.1f}h old")
            for p in o.procs[:4]:
                console.print(f"  {describe(p)}")
        if not execute:
            console.print("[dim]Dry-run. Re-run with --execute to kill these groups.[/dim]")
            return
        if not yes and not typer.confirm(f"Kill {sum(len(o.procs) for o in orphans)} process(es) in "
                                         f"{len(orphans)} group(s)?"):
            console.print("Aborted.")
            return
        store = Store()
        for o in orphans:
            o.cpu_percent = group_cpu(o.procs)
            if o.cpu_percent > pol.reap_max_cpu_percent:
                console.print(f"[yellow]{o.name}: busy ({o.cpu_percent:.0f}% CPU), skipped[/yellow]")
                continue
            n = kill_group(o.procs)
            store.add_event("reap", f"{o.name}: killed {n} process(es) (manual)", key=o.entry_path, family=o.name)
            console.print(f"[green]{o.name}: killed {n}[/green]")

    @app.command("run")
    def run_cmd(
        cmd: list[str] = typer.Argument(..., help="Command to run, after --"),
        app_name: str = typer.Option("app", "--app", help="Name for the private temp folder"),
        quota_gb: float = typer.Option(2.0, "--quota-gb", help="Evict oldest files above this size"),
    ):
        """Run a command with a private, size-capped TEMP that is deleted on exit (leak prevention)."""
        code = run_sandboxed(cmd, app_name, int(quota_gb * 1024**3))
        raise typer.Exit(code)

    @app.command()
    def sweep():
        """Remove private temp folders left by crashed `yuma run` sessions."""
        removed = sweep_stale()
        console.print(f"Removed {len(removed)} stale folder(s)." if removed else "Nothing stale.")

    @app.command()
    def forecast():
        """Predict when the disk fills, from snapshot history."""
        store = Store()
        snaps = store.snapshots(since=time.time() - 14 * 86400)
        f = forecast_disk(snaps)
        if f is None:
            console.print("Not enough history yet (need 3+ snapshots over 1h+). Run `yuma watch`.")
            return
        eta = f"full in about {f.days_to_full:.0f} days" if f.days_to_full is not None else "stable or growing"
        console.print(f"Free {_hb(f.free_bytes)}; trend {_hb(f.bytes_per_day)}/day: {eta}")
        g = temp_growth_per_day(snaps)
        if g is not None:
            console.print(f"Temp itself grows {_hb(g)}/day (before cleaning effects)")

    @app.command()
    def digest(
        days: int = typer.Option(7, "--days"),
        html_out: Path = typer.Option(None, "--html", help="Also write an HTML report to this path"),
    ):
        """Digest: freed, leaked, top offenders, fixed vs regressed."""
        d = build_digest(Store(), days)
        console.print(render_text(d), markup=False, highlight=False)
        if html_out:
            html_out.write_text(render_html(d), encoding="utf-8")
            console.print(f"Wrote {html_out}")

    @app.command()
    def events(
        days: int = typer.Option(2, "--days"),
        kind: str = typer.Option(None, "--kind", help="alert | action | proposal | reap | suggest | ..."),
        limit: int = typer.Option(40, "--limit"),
    ):
        """Log of alerts and automatic actions (including dry-run decisions)."""
        rows = Store().events(since=time.time() - days * 86400, kind=kind, limit=limit)
        if not rows:
            console.print("No events.")
            return
        for e in rows:
            tag = " [dry-run]" if e["dry_run"] else ""
            console.print(f"{_ts(e['ts'])}  {e['kind']:<12}{tag} {e['message']}", markup=False, highlight=False)

    @app.command("pause")
    def pause_cmd(reason: str = typer.Argument("", help="Why (shown in `yuma policy`)")):
        """Kill switch: stop all automatic actions. Observation and alerts continue."""
        pause(reason)
        console.print("[yellow]Paused.[/yellow] Automatic kill/quarantine/delete disabled. `yuma resume` to lift.")

    @app.command("resume")
    def resume_cmd():
        """Lift the kill switch."""
        console.print("Resumed." if resume() else "Was not paused.")
