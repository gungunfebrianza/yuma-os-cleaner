"""CLI for the proactive side of yuma: snapshot, watch, policy, why, reap, run, forecast, digest."""
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import typer
from yuma.out import LazyConsole as Console
from yuma.out import escape
from yuma.out import Table

from yuma import complete, out
from yuma.admin import is_admin
from yuma.paths import temp_roots
from yuma.platforms import IS_MAC, IS_WINDOWS, open_in_default_app
from yuma.policy import (PolicyError, is_paused, load_policy, pause, policy_path, resume, write_starter)
from yuma.procs import ProcInfo, describe, find_orphans, group_cpu, kill_group, list_procs
from yuma.store import Store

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
    kw = {"creationflags": 0x08000000} if IS_WINDOWS else {}
    try:
        r = subprocess.run(["schtasks", *args], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL, **kw)
        return r.returncode == 0, (r.stdout + r.stderr).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)


def _quarantine_entry(path: str, roots: list[str], store: Store) -> str:
    """Move the contents of one top-level temp entry to quarantine, then drop it if now empty.
    Refuses anything that is not a direct child of a temp root."""
    from yuma.cleaner import clean_target
    from yuma.quarantine import Quarantine
    from yuma.targets import Target

    parent = os.path.normcase(os.path.dirname(os.path.normpath(path)))
    if parent not in {os.path.normcase(os.path.normpath(r)) for r in roots}:
        return f"[yellow]not cleaned, outside temp roots: {path}[/yellow]"
    q = Quarantine()
    res = clean_target(Target("reap", [path], "", literal=True), min_age_days=0, dry_run=False, quarantine=q,
                       walk_threads=4)
    try:
        os.rmdir(path)
    except OSError:
        pass
    store.add_event("action", f"quarantine {os.path.basename(path)} after reap: {res.deleted} files, "
                              f"{res.bytes_freed} bytes", family=os.path.basename(path),
                    data={"mode": "quarantine", "files": res.deleted, "bytes": res.bytes_freed,
                          "status": "done", "quarantine_run": q.run_id})
    return (f"  quarantined {res.deleted} file(s), {_hb(res.bytes_freed)}; "
            f"{res.skipped_locked} locked. Undo: yuma restore {q.run_id}")


def register(app: typer.Typer, console: Console) -> None:
    @app.command()
    def snapshot(
        full: bool = typer.Option(True, "--full/--quick", help="--quick lists top-level entries only"),
        top: int = typer.Option(15, "--top"),
        save: bool = typer.Option(True, "--save/--no-save", help="Store in the history DB"),
    ):
        """Take a snapshot of temp grouped by family (who makes what)."""
        from yuma.snapshot import take_snapshot

        t0 = time.time()
        with console.status("Snapshotting temp..."):
            snap = take_snapshot(full=full)
        if save:
            with Store() as store:
                store.add_snapshot(snap)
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
        out.done(
            f"snapshot ({'full' if full else 'quick'}): {snap.total_entries:,} entries"
            + (f", {_hb(snap.total_bytes)}" if full else "") + f", free {_hb(snap.free_bytes)}",
            full=full, entries=snap.total_entries, files=snap.total_files, bytes=snap.total_bytes,
            free_bytes=snap.free_bytes, disk_bytes=snap.disk_bytes,
            families=[{"family": f.family, "entries": f.entries, "files": f.files, "bytes": f.bytes}
                      for f in ranked[:top]],
        )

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
        if (install or uninstall) and not IS_WINDOWS:
            from yuma import launchd, systemd
            from yuma.paths import app_dir

            sched = launchd if IS_MAC else systemd
            ok, msg = sched.uninstall() if uninstall else sched.install(interval or pol.interval_minutes,
                                                                        app_dir() / "logs")
            console.print(f"{launchd.LABEL if IS_MAC else systemd.UNIT}: {msg if ok else 'FAILED: ' + msg}")
            if install and ok:
                console.print("Stop everything with `yuma pause`, remove with `yuma watch --uninstall`.")
            if not ok:
                raise typer.Exit(1)
            return
        if uninstall:
            for name in (TASK_WATCH, TASK_LOGON):
                ok, msg = _schtasks(["/Delete", "/TN", name, "/F"])
                console.print(f"{name}: {'removed' if ok else msg}")
            from yuma.notify import unregister_url_handler

            unregister_url_handler()
            return
        if install:
            mins = interval or pol.interval_minutes
            cmd = f'"{_pythonw()}" -m yuma watch --once'
            jobs = [(TASK_WATCH, ["/SC", "MINUTE", "/MO", str(mins)], cmd),
                    (TASK_LOGON, ["/SC", "ONLOGON"], cmd + " --logon")]
            for name, sched, tr in jobs:
                ok, msg = _schtasks(["/Create", "/TN", name, *sched, "/TR", tr, "/F"])
                console.print(f"{name}: {'registered' if ok else 'FAILED: ' + msg}")
            from yuma.notify import register_url_handler

            ok, msg = register_url_handler(_pythonw())
            console.print(f"Restore button on notifications: {msg if ok else 'not set up (' + msg + ')'}")
            console.print("Stop everything with `yuma pause`, remove with `yuma watch --uninstall`.")
            return

        from yuma.fsio import ProcessLock
        from yuma.paths import state_dir

        with ProcessLock(state_dir() / "watch.lock") as locked_ok:
            if not locked_ok:
                console.print("[dim]Another `yuma watch` instance is already running; skipping overlapping tick.[/dim]")
                return
            from yuma.paths import app_dir
            from yuma.watch import rotate_log

            rotate_log(app_dir() / "logs" / "watch.log")  # written by the systemd/launchd job
            with Store() as store:
                pfile = policy_path()
                pol_mtime = pfile.stat().st_mtime if pfile.exists() else 0.0

                def run_tick():
                    nonlocal pol, pol_mtime
                    # Auto-reload policy.toml on mtime change in long-running watch loops
                    try:
                        cur_mt = pfile.stat().st_mtime if pfile.exists() else 0.0
                        if cur_mt and cur_mt != pol_mtime:
                            pol = load_policy()
                            pol_mtime = cur_mt
                    except PolicyError as e:
                        console.print(f"[yellow]policy reload skipped: {e}[/yellow]")
                    from yuma.devcache import CACHES
                    from yuma.hibernate import status as hibernate_status
                    from yuma.notify import toast
                    from yuma.startup_ops import scan_with_history
                    from yuma.watch import adaptive_due, battery_saver_reason, plan_next_tick, tick
                    t_now = time.time()
                    if once and not now and not logon and not dry_run:  # only the scheduled ticks wait
                        ok, nxt = adaptive_due(pol, store, t_now, temp_roots())
                        if not ok:
                            console.print(f"[dim]{datetime.now():%H:%M:%S} quiet lately: next full tick at {nxt} "
                                          f"(adaptive_ticks; `yuma watch --once --now` runs one anyway)[/dim]")
                            return
                    light = battery_saver_reason() if (pol.battery_saver and not now) else None
                    rep = tick(pol, store, dry_run=dry_run, force=now, logon=logon, light=light,
                               notify=toast if notify else None,
                               startup_fn=(lambda st: scan_with_history(st, track=not dry_run,
                                                                        unused_days=pol.startup_unused_days))
                               if IS_WINDOWS else None,
                               caches=list(CACHES.values()), hiber_fn=hibernate_status if IS_WINDOWS else None,
                               sample_mem=True)
                    if not dry_run:
                        plan_next_tick(pol, store, rep, t_now)
                        from yuma import fsevents

                        fsevents.bookmark(store, t_now)  # `yuma recent` replays FSEvents from these (macOS)
                    console.print(f"[dim]{datetime.now():%H:%M:%S}[/dim] {rep.snapshot.total_entries:,} entries, "
                                  f"{'full' if rep.snapshot.full else 'quick'}, trigger={rep.trigger}, "
                                  f"{len(rep.alerts)} alert(s), {len(rep.orphans)} orphan group(s), "
                                  f"{_hb(rep.actions.bytes_freed) if rep.actions else '0 B'} freed")
                    for a in rep.alerts:
                        console.print(f"  [yellow]{escape(a.message)}[/yellow]")
                    for m in rep.new_startup:
                        console.print(f"  [yellow]{escape(m)}[/yellow]")
                    for m in rep.extras:
                        console.print(f"  {escape(m)}")
                    for s in rep.skipped:
                        console.print(f"  [dim]{escape(s)}[/dim]")
                    if rep.actions:
                        for p in rep.actions.proposals:
                            console.print(f"  [dim]{p.mode} {p.name}: {p.files} files, {_hb(p.bytes)} [{p.status}] "
                                          f"{p.detail}[/dim]")
                if once:
                    run_tick()
                    return
                if not dry_run:
                    from yuma.bootperf import probe_in_background
                    probe_in_background()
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
        suggest: bool = typer.Option(False, "--suggest", help="Propose [[rule]] stanzas from history"),
        simulate: int = typer.Option(0, "--simulate", min=0, help="Replay current policy against last N days of history"),
    ):
        """Show the policy, write a starter file, suggest rules from history, or simulate impact."""
        if init:
            try:
                p = write_starter(force=force)
                console.print(f"Wrote {p}")
                out.done(f"policy: wrote {p}", path=str(p))
            except FileExistsError as e:
                out.fail(f"{e} exists. Use --force to overwrite.")
            return
        if suggest:
            from yuma.inventory import suggest_policy
            with Store() as store:
                props = suggest_policy(store, days=7)
            if not props:
                console.print("Not enough recurring temp growth in history to suggest rules yet.")
                out.done("policy --suggest: none", proposals=[])
                return
            console.print("[bold]Suggested [[rule]] stanzas (paste into policy.toml):[/bold]\n")
            for p in props:
                console.print(f"# ~{_hb(p['est_weekly_bytes'])}/week ({p['inflow_entries']} entries, {p['trend']})")
                console.print(p["toml"], markup=False, highlight=False)
            out.done(f"policy --suggest: {len(props)} rule(s) proposed", proposals=props)
            return
        pol = _policy(console)
        if simulate:
            from yuma.inventory import simulate_policy
            with Store() as store:
                sim = simulate_policy(pol, store, days=simulate)
            console.print(f"[bold]Policy simulation (last {simulate}d, {sim['snapshots']} full snapshots):[/bold]")
            console.print(f"  Would quarantine: {_hb(sim['quarantine_bytes'])}  |  delete: {_hb(sim['delete_bytes'])}"
                          f"  |  suggest: {_hb(sim['suggest_bytes'])}")
            for m in sim["matched"][:10]:
                console.print(f"  {m['mode']:<10} {m['family']:<38} ~{_hb(m['est_period_bytes'])} (rule: {m['rule']})")
            out.done(f"policy --simulate {simulate}d: quarantine {_hb(sim['quarantine_bytes'])}, "
                     f"delete {_hb(sim['delete_bytes'])}", **sim)
            return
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
        out.done(f"policy: {len(pol.rules)} rule(s), paused={is_paused()}",
                 paused=is_paused(), rules=[{"match": r.match, "age_days": r.age_days, "mode": r.mode, "reap": r.reap}
                                            for r in pol.rules])

    @app.command()
    def why(
        family: str = typer.Argument(..., help="Family or a real entry name, e.g. webscout-crv-tab-profile-65036",
                                     autocompletion=complete.families),
        prompt: bool = typer.Option(False, "--prompt", help="Print a ready-to-paste fix prompt for the owning repo"),
    ):
        """Attribute a family: when it started, how fast it grows, which processes hold it."""
        from yuma.attribute import attribute, make_fix_prompt
        from yuma.families import family_of

        fam = family_of(family)
        with console.status(f"Inspecting {fam}..."):
            att = attribute(fam, temp_roots(), list_procs())
        if not att.entries:
            out.fail(f"No entries of family {fam} in temp right now.")
        console.print(f"[bold]{fam}[/bold]: {att.entries:,} entries, first {_ts(att.first_created)}, "
                      f"latest {_ts(att.last_created)}")
        console.print("new per day: " + ", ".join(f"{d} {n}" for d, n in list(att.per_day.items())[-10:]))
        console.print("holders:" + ("" if att.holders else " none running"))
        for h in att.holders:
            console.print(f"  {h}")
        if att.orphaned:
            console.print("[red]Orphaned: parent process is dead, nothing will clean these up.[/red]")
        fix_prompt = make_fix_prompt(att) if prompt else None
        if fix_prompt:
            console.print("\n" + fix_prompt, markup=False, highlight=False)
        out.done(
            f"why {fam}: {att.entries:,} entries, {len(att.holders)} holder(s)"
            + (" (orphaned)" if att.orphaned else ""),
            family=fam, entries=att.entries, first_created=att.first_created, last_created=att.last_created,
            per_day=att.per_day, holders=att.holders, orphaned=att.orphaned,
            **({"prompt": fix_prompt} if fix_prompt else {}),
        )

    @app.command()
    def reap(
        execute: bool = typer.Option(False, "--execute", help="Kill the orphan process groups"),
        yes: bool = typer.Option(False, "--yes", "-y"),
        everything: bool = typer.Option(False, "--all", help="Include families without a policy rule"),
        grace: float = typer.Option(-1, "--grace-minutes", help="Only groups older than this (default: policy)"),
        clean: bool = typer.Option(False, "--clean", help="After killing, quarantine the temp entry they held "
                                                          "(undo with `yuma restore`)"),
        reparented: bool = typer.Option(False, "--include-reparented",
                                        help="Also groups adopted by init or systemd --user (Linux): maybe "
                                             "orphans, maybe desktop apps. Listed, and killed only with --execute"),
    ):
        """Find processes that hold temp dirs after their parent died. Kills only with --execute."""
        if execute:
            out.require_yes(yes, "kill orphan processes")
        pol = _policy(console)
        roots = temp_roots()
        grace_s = (pol.reap_grace_minutes if grace < 0 else grace) * 60
        with console.status("Scanning processes for orphan groups..."):
            orphans = find_orphans(list_procs(), roots, time.time(), grace_s,
                                   reparented=reparented or pol.reap_reparented)
        if not everything:
            orphans = [o for o in orphans if (r := pol.rule_for(o.name)) and r.reap != "off"]
        if not orphans:
            console.print("No orphan process groups.")
            out.done("reap: no orphan process groups", orphans=[])
            return
        rows = [{"name": o.name, "entry": o.entry_path, "count": len(o.procs), "age_h": round(o.age_s / 3600, 2),
                 "pids": [p.pid for p in o.procs]} for o in orphans]
        for o in orphans:
            console.print(f"[bold]{o.name}[/bold]: {len(o.procs)} process(es), {o.age_s / 3600:.1f}h old"
                          + (" [yellow](adopted by the service manager: may be a running app)[/yellow]"
                             if o.reparented else ""))
            for p in o.procs[:4]:
                console.print(f"  {describe(p)}")
        if not execute:
            console.print("[dim]Dry-run. Re-run with --execute to kill these groups.[/dim]")
            out.done(f"reap: {len(orphans)} orphan group(s) found; dry-run", dry_run=True, orphans=rows)
            return
        if not yes and not out.confirm(f"Kill {sum(len(o.procs) for o in orphans)} process(es) in "
                                         f"{len(orphans)} group(s)?"):
            console.print("Aborted.")
            return
        killed_total = 0
        with Store() as store:
            for o in orphans:
                o.cpu_percent = group_cpu(o.procs)
                if o.cpu_percent > pol.reap_max_cpu_percent:
                    console.print(f"[yellow]{o.name}: busy ({o.cpu_percent:.0f}% CPU), skipped[/yellow]")
                    continue
                n = kill_group(o.procs)
                killed_total += n
                store.add_event("reap", f"{o.name}: killed {n} process(es) (manual)", key=o.entry_path, family=o.name)
                console.print(f"[green]{o.name}: killed {n}[/green]")
                if clean and n:
                    console.print(_quarantine_entry(o.entry_path, roots, store))
        out.done(f"reap: killed {killed_total} process(es) across {len(orphans)} group(s)",
                 dry_run=False, killed=killed_total, orphans=rows)

    @app.command("url", hidden=True)
    def url_cmd(url: str = typer.Argument(..., help="yuma://restore/<run>")):
        """Opened by a notification's Restore button: puts that quarantine run back (never overwrites)."""
        from yuma.notify import parse_url, toast
        from yuma.quarantine import restore_detailed

        parsed = parse_url(url)
        if parsed is None:
            out.fail(f"not a yuma link this version handles: {url!r}")
        _verb, run = parsed
        try:
            restored, problems, nbytes = restore_detailed(run)
        except (FileNotFoundError, ValueError) as e:
            toast("yuma: restore failed", str(e))
            out.fail(str(e))
        try:
            with Store() as store:
                store.add_event("restore", f"restored {restored} file(s) ({_hb(nbytes)}) from {run} (notification)",
                                key=run, data={"files": restored, "bytes": nbytes, "problems": len(problems)})
        except Exception:  # noqa: BLE001  history only
            pass
        msg = f"restored {restored} file(s), {_hb(nbytes)}" + (f"; {len(problems)} skipped" if problems else "")
        toast("yuma: restored", f"{run}: {msg}")
        console.print(msg)
        out.done(f"url: {msg}", run=run, restored=restored, bytes=nbytes, problems=problems[:20])

    @app.command("run")
    def run_cmd(
        cmd: list[str] = typer.Argument(..., help="Command to run, after --"),
        app_name: str = typer.Option("app", "--app", help="Name for the private temp folder"),
        quota_gb: float = typer.Option(2.0, "--quota-gb", help="Evict oldest files above this size"),
        base: Path = typer.Option(None, "--base", help="Folder for the private TEMP, e.g. on another drive "
                                                       "(default %LOCALAPPDATA%\\yuma\\sandbox)"),
        ensure_free: str = typer.Option(None, "--ensure-free",
                                        help="First make sure the drive of the current folder has this much free "
                                             "(e.g. 20G): if not, `yuma rescue` frees the difference (deleting, "
                                             "the same safety checks), then the command runs"),
        strict: bool = typer.Option(False, "--strict", help="With --ensure-free: do not run the command when the "
                                                            "space could not be freed (exit code 3)"),
        private_temp: bool = typer.Option(True, "--private-temp/--no-private-temp",
                                          help="Give the command its own size-capped TEMP (default) or the normal one"),
    ):
        """Run a command with a private, size-capped TEMP that is deleted on exit (leak prevention).

        `yuma run --ensure-free 20G -- cargo build` frees space first when the drive is short of it."""
        if ensure_free:
            from yuma.budgets import parse_bytes
            from yuma.diskcli import ensure_free as free_up
            from yuma.platforms import volume_label, volume_of

            try:
                need = parse_bytes(ensure_free)
            except ValueError as e:
                out.fail(str(e))
            vol = volume_of(os.getcwd())
            have = free_up(vol, need, console)
            if have < need:
                msg = (f"{volume_label(vol)}: {_hb(have)} free after rescue, still under {_hb(need)}; "
                       f"`yuma status` shows what else holds the space")
                if strict:
                    console.print(f"[red]{msg}. Not running the command (--strict).[/red]")
                    raise typer.Exit(3)
                console.print(f"[yellow]{msg}. Running the command anyway.[/yellow]")
        if not private_temp:
            try:
                code = subprocess.call(cmd)
            except OSError as e:
                out.fail(f"cannot run {cmd[0]}: {e}")
            raise typer.Exit(code)
        from yuma.sandbox import run_sandboxed

        code = run_sandboxed(cmd, app_name, int(quota_gb * 1024**3), base=base)
        raise typer.Exit(code)

    @app.command()
    def sweep():
        """Remove private temp folders left by crashed `yuma run` sessions."""
        from yuma.sandbox import sweep_stale

        removed = sweep_stale()
        console.print(f"Removed {len(removed)} stale folder(s)." if removed else "Nothing stale.")
        out.done(f"sweep: removed {len(removed)} stale sandbox folder(s)", removed=removed)

    @app.command()
    def forecast():
        """Predict when the disk fills, from snapshot history, with what-if mitigation scenarios."""
        from yuma.forecast import forecast_disk, temp_growth_per_day, what_if_forecast

        with Store() as store:
            snaps = store.snapshots(since=time.time() - 14 * 86400)
        f = forecast_disk(snaps)
        if f is None:
            console.print("Not enough history yet (need 3+ snapshots over 1h+). Run `yuma watch`.")
            out.done("forecast: not enough history (run `yuma watch`)", free=None)
            return
        eta = f"full in about {f.days_to_full:.0f} days" if f.days_to_full is not None else "stable or growing"
        conf = f" (fit R²={f.confidence:.2f})" if f.confidence is not None else ""
        console.print(f"Free {_hb(f.free_bytes)}; trend {_hb(f.bytes_per_day)}/day: {eta}[dim]{conf}[/dim]")
        g = temp_growth_per_day(snaps)
        if g is not None:
            console.print(f"Temp itself grows {_hb(g)}/day (inflow, before cleaning)")
        scenarios = what_if_forecast(snaps, f)
        for sc in scenarios:
            proj = "stable" if sc["projected_days_to_full"] is None else f"~{sc['projected_days_to_full']:.0f} days"
            console.print(f"  [dim]What-if auto-quarantining {', '.join(sc['families'])} "
                          f"(-{_hb(sc['saved_bytes_per_day'])}/day): runway -> {proj}[/dim]")
        out.done(f"forecast: free {_hb(f.free_bytes)}, {_hb(f.bytes_per_day)}/day, {eta}", free=f.free_bytes,
                 per_day=int(f.bytes_per_day), days_to_full=f.days_to_full, confidence=f.confidence,
                 temp_per_day=g, what_if=scenarios)

    @app.command()
    def digest(
        days: int = typer.Option(7, "--days"),
        html_out: Path = typer.Option(None, "--html", help="Also write an HTML report to this path"),
    ):
        """Digest: freed, leaked, top offenders, fixed vs regressed."""
        from yuma.digest import build_digest, render_html, render_text

        with console.status(f"Building {days}-day digest..."):
            with Store() as store:
                d = build_digest(store, days)
        console.print(render_text(d), markup=False, highlight=False)
        if html_out:
            html_out.write_text(render_html(d), encoding="utf-8")
            console.print(f"Wrote {html_out}")
        out.done(
            f"digest ({days}d): {_hb(d.freed_bytes)} freed, {d.reaped_groups} reaped, {d.alerts} alert(s), "
            f"{len(d.offenders)} offender(s)",
            days=d.days, snapshots=d.snapshots, freed_bytes=d.freed_bytes, reaped_groups=d.reaped_groups,
            alerts=d.alerts,
            offenders=[{"family": o.family, "inflow_entries": o.inflow_entries, "inflow_bytes": o.inflow_bytes,
                        "now_entries": o.now_entries, "now_bytes": o.now_bytes, "trend": o.trend}
                       for o in d.offenders[:20]],
        )

    @app.command()
    def events(
        days: int = typer.Option(2, "--days"),
        kind: str = typer.Option(None, "--kind", help="alert | action | proposal | reap | suggest | ..."),
        limit: int = typer.Option(40, "--limit"),
    ):
        """Log of alerts and automatic actions (including dry-run decisions)."""
        with Store() as store:
            rows = store.events(since=time.time() - days * 86400, kind=kind, limit=limit)
        if not rows:
            console.print("No events.")
            out.done("events: none", events=[])
            return
        for e in rows:
            tag = " [dry-run]" if e["dry_run"] else ""
            console.print(f"{_ts(e['ts'])}  {e['kind']:<12}{tag} {e['message']}", markup=False, highlight=False)
        out.done(f"events: {len(rows)} event(s) in last {days}d", events=rows)

    @app.command()
    def report(
        out: Path = typer.Option(Path("yuma-report.html"), "--out", help="HTML file to write"),
        days: int = typer.Option(30, "--days"),
        min_age_days: float = typer.Option(7.0, "--min-age-days", help="Cutoff used for the age insight"),
        analyze_temp: bool = typer.Option(True, "--analyze/--no-analyze",
                                          help="Walk temp now for treemap, age histogram, excluded audit"),
        show: bool = typer.Option(False, "--open", help="Open the report in the browser"),
    ):
        """One self-contained HTML report: families, trends, leak vs freed, treemap, ages, locks, health."""
        from yuma.analyze import analyze
        from yuma.cli import _load_excludes
        from yuma.report import collect_report, render_report

        pol = _policy(console)
        roots = temp_roots()
        analysis = None
        if analyze_temp:
            with console.status("Walking temp for treemap and age histogram..."):
                analysis = analyze(roots, _load_excludes(None))
        orphans = find_orphans(list_procs(), roots, time.time(), pol.reap_grace_minutes * 60)
        with console.status("Building report..."):
            with Store() as store:
                data = collect_report(store, pol, days=days, analysis=analysis, orphans=orphans,
                                      min_age_days=min_age_days)
        out_path = out
        out_path.write_text(render_report(data), encoding="utf-8")
        console.print(f"Wrote {out_path.resolve()}  (health {data.health.score}/100, {data.health.grade})")
        if show:
            open_in_default_app(str(out_path.resolve()))
        from yuma import out as out_mod
        out_mod.done(f"report: wrote {out_path.resolve()} (health {data.health.score}/100, {data.health.grade})",
                     path=str(out_path.resolve()), health_score=data.health.score, grade=data.health.grade)

    @app.command()
    def health():
        """Unified 7-pillar health score 0-100: temp, leaks, orphans, locks, free disk, startup, and memory."""
        from yuma.health import compute_health
        from yuma.memory import sample_system

        pol = _policy(console)
        now = time.time()
        with console.status("Computing unified 7-pillar health score..."):
            orphans = find_orphans(list_procs(), temp_roots(), now, pol.reap_grace_minutes * 60)
            mem_view = None
            try:
                sm = sample_system()
                mem_view = {"percent": sm.percent, "commit_total": sm.commit_total, "commit_limit": sm.commit_limit,
                            "leaks": [], "spikes": []}
            except Exception:  # noqa: BLE001
                pass
            startup_cost = None
            if IS_WINDOWS:
                try:
                    from yuma.startup import WinBackend, boot_cost, scan
                    startup_cost = boot_cost(scan(WinBackend(), deep=False))
                except Exception:  # noqa: BLE001
                    pass
            with Store() as store:
                h = compute_health(pol, store.snapshots(since=now - 3 * 86400, totals_only=True), len(orphans),
                                   store.runs(since=now - 14 * 86400), now, startup=startup_cost, memory=mem_view)
        colour = {"good": "green", "fair": "yellow", "poor": "red"}[h.grade]
        console.print(f"Health [{colour}]{h.score}/100 ({h.grade})[/{colour}]  alert below {pol.health_min_score}")
        for p in h.parts:
            console.print(f"  {p.name:<13} -{p.penalty:>4.0f} / {p.max_penalty:<3} {p.detail}")
        out.done(
            f"health: {h.score}/100 ({h.grade})",
            score=h.score, grade=h.grade, alert_below=pol.health_min_score,
            parts=[{"name": p.name, "penalty": round(p.penalty, 1), "max": p.max_penalty, "detail": p.detail}
                   for p in h.parts],
        )

    @app.command()
    def locked(
        limit: int = typer.Option(15, "--limit"),
        days: int = typer.Option(14, "--days"),
    ):
        """Files the last cleans could not remove, with the process holding each, plus orphan groups."""
        from yuma.owners import owners_map

        with console.status("Checking recent locked files and orphan processes..."):
            with Store() as store:
                seen, rows = set(), []
                for r in reversed(store.runs(since=time.time() - days * 86400)):
                    for item in r["locked_top"]:
                        if item["path"] not in seen and len(rows) < limit:
                            seen.add(item["path"])
                            rows.append(item)
            # One batched system query instead of N+1 /proc scans or lsof invocations
            om = owners_map([it["path"] for it in rows]) if rows else {}
            resolved = []
            for item in rows:
                owners = [f"{n} ({p})" for p, n in om.get(item["path"], [])]
                resolved.append({**item, "owners": owners, "who": ", ".join(owners) or item["reason"]})
            orphans = find_orphans(list_procs(), temp_roots(), time.time(), 0)
        if resolved:
            table = Table(title="locked files from recent cleans")
            table.add_column("File", overflow="fold")
            table.add_column("Size", justify="right")
            table.add_column("Held by")
            for item in resolved:
                table.add_row(item["path"], _hb(item["size"]), item["who"])
            console.print(table)
        else:
            console.print("No locked files recorded in recent cleans.")
        for o in orphans:
            console.print(f"[red]orphan[/red] {o.name}: {len(o.procs)} process(es), {o.age_s / 3600:.1f}h old. "
                          f"Fix: yuma reap --execute --clean --all")
        out.done(
            f"locked: {len(resolved)} file(s), {len(orphans)} orphan group(s)",
            locked=resolved,
            orphans=[{"name": o.name, "count": len(o.procs), "age_h": round(o.age_s / 3600, 2)} for o in orphans],
        )

    @app.command("mem")
    def mem_cmd(
        top: int = typer.Option(15, "--top", min=1, help="Rows to show"),
        watch: int = typer.Option(0, "--watch", min=0, max=600,
                                  help="Sample again after N seconds to show who is growing"),
        free: list[str] = typer.Option(None, "--free", help="Close every process of this exe (repeatable). Preview unless --execute"),
        execute: bool = typer.Option(False, "--execute", help="With --free: really close them"),
        yes: bool = typer.Option(False, "--yes", help="With --execute: no prompt"),
    ):
        """Who is eating your RAM: apps grouped by exe, biggest processes, startup apps, leaks, spikes, kernel growth."""
        from yuma.memory import (MB, MemTracker, advise, baseline_for, plan_close, protected_pids, sample_processes,
                                 sample_system, service_map)

        tracker = MemTracker(top=top)
        with console.status("Sampling memory, services and processes..."):
            services = service_map()
            items = None
            try:
                from yuma.startup import WinBackend, scan
                items = scan(WinBackend(), deep=False)
            except Exception:  # noqa: BLE001 - the startup join is a bonus, never a reason to fail
                pass
            with Store() as store:
                def sample(ts):
                    procs, system = sample_processes(), sample_system()
                    base = baseline_for(store, procs, system, ts)
                    return procs, tracker.add(ts, procs, system, services, baseline=base, startup_items=items)

                t0 = time.time()
                _procs, view = sample(t0)
        if watch:
            with console.status(f"Sampling over {watch}s to measure growth..."):
                # Take periodic samples over the actual watch window (without backdating t0!)
                steps = max(2, min(6, int(watch)))
                step_s = watch / steps
                with Store() as store:
                    for _ in range(steps):
                        time.sleep(step_s)
                        ts_now = time.time()
                        procs, system = sample_processes(), sample_system()
                        base = baseline_for(store, procs, system, ts_now)
                        view = tracker.add(ts_now, procs, system, services, baseline=base, startup_items=items)
                # Compute per-hour rate directly across the watched window even if watch < 120s
                from yuma.memory import slope_per_hour
                for g in view["groups"]:
                    if g["per_hour"] is None:
                        s = tracker.series(g["name"])
                        if len(s) >= 2 and s[-1][0] - s[0][0] >= 1.0:
                            r = slope_per_hour(s)
                            g["per_hour"] = None if r is None else int(r)
        view["advice"] = advise(view)
        gb = 1024 ** 3
        commit = (f", commit {view['commit_total'] / gb:.1f} of {view['commit_limit'] / gb:.1f} GB"
                  if view["commit_limit"] else "")
        handles = f", {view['handle_count']:,} handles" if view.get("handle_count") else ""
        console.print(f"RAM {view['percent']:.0f}% used: {view['used'] / gb:.1f} of {view['total'] / gb:.1f} GB, "
                      f"{view['proc_count']} processes{handles}, {'page file' if IS_WINDOWS else 'swap'} "
                      f"{view['swap_used'] / gb:.1f} of {view['swap_total'] / gb:.1f} GB{commit}")
        t = Table(title="Apps (all processes of one exe)")
        for c, j in (("App", "left"), ("Procs", "right"), ("RAM", "right"), ("Share", "right"),
                     ("Per hour", "right"), ("", "left")):
            t.add_column(c, justify=j)
        for g in view["groups"]:
            rate = "-" if g["per_hour"] is None else f"{g['per_hour'] / MB:+.0f} MB"
            flag = "[red]possible leak[/red]" if g["leak"] else "[yellow]jumped recently[/yellow]" if g["spike"] else ""
            t.add_row(g["name"] + (" [dim](system)[/dim]" if g["system"] else ""), str(g["count"]),
                      f"{g['rss'] / MB:,.0f} MB", f"{g['share']}%", rate, flag)
        console.print(t)
        for g in view["groups"]:
            if g["roles"]:
                console.print(f"[dim]{g['name']}: " + ", ".join(
                    f"{r['role']} x{r['count']} ({r['rss'] / MB:,.0f} MB)" for r in g["roles"][:6]) + "[/dim]")
        t = Table(title="Biggest single processes")
        for c, j in (("PID", "right"), ("Name", "left"), ("RAM", "right"), ("Hosts", "left")):
            t.add_column(c, justify=j)
        for p in view["procs"]:
            t.add_row(str(p["pid"]), p["name"], f"{p['rss'] / MB:,.0f} MB", ", ".join(p["services"]))
        console.print(t)
        if view["startup"]:
            t = Table(title="Started with Windows, holding RAM now")
            for c, j in (("Startup app", "left"), ("Source", "left"), ("RAM", "right")):
                t.add_column(c, justify=j)
            for r in view["startup"]:
                t.add_row(r["name"], r["source"], f"{r['rss'] / MB:,.0f} MB")
            console.print(t)
        style = {"bad": "red", "warn": "yellow", "info": "dim"}
        for a in view["advice"]:
            console.print(f"[{style[a['kind']]}]{a['text']}[/{style[a['kind']]}]")
        if free:
            plan = plan_close(sample_processes(), free, protected_pids())
            for r in plan["refused"]:
                console.print(f"[yellow]skip {r['name']}: {r['reason']}[/yellow]")
            for tg in plan["targets"]:
                console.print(f"{'Closing' if execute else 'Would close'} {tg['name']}: {tg['count']} process(es), "
                              f"{tg['rss'] / MB:,.0f} MB")
            if not execute:
                console.print("[dim]Preview only. Add --execute to close them (unsaved work in them is lost).[/dim]")
            elif plan["targets"]:
                if not yes and not out.confirm("Close these apps now? Unsaved work in them is lost."):
                    raise typer.Exit(1)
                with Store() as st:
                    for tg in plan["targets"]:
                        n = kill_group([ProcInfo(q.pid, 0, q.create_time, q.name) for q in tg["procs"]])
                        st.add_event("mem-free", f"closed {tg['name']}: {n} of {tg['count']} process(es), "
                                                 f"{tg['rss'] // MB} MB", key=tg["name"].lower(), family=tg["name"])
                        console.print(f"closed {tg['name']}: {n} process(es)")
        elif not watch:
            console.print("[dim]Add --watch 30 to measure which app is growing, --free <exe> to close one.[/dim]")
        out.done(
            f"mem: {view['percent']:.0f}% used ({view['used'] / gb:.1f} / {view['total'] / gb:.1f} GB), "
            f"{view['proc_count']} processes",
            percent=view["percent"], used=view["used"], total=view["total"], proc_count=view["proc_count"],
            groups=view["groups"], procs=view["procs"], leaks=view["leaks"], spikes=view["spikes"],
            advice=view["advice"],
        )

    @app.command()
    def serve(
        port: int = typer.Option(8766, "--port", help="HTTP port (default 8766, browser-safe)"),
        host: str = typer.Option("127.0.0.1", "--host", help="Bind address. Loopback by default: there is no login"),
        interval: float = typer.Option(10.0, "--interval", min=1, help="Seconds between live samples"),
        allow_host: list[str] = typer.Option(None, "--allow-host", help="Extra Host header name to accept (repeatable)"),
        show: bool = typer.Option(False, "--open", help="Open the page in the browser"),
        allow_changes: bool = typer.Option(False, "--allow-changes",
                                           help="Let the /startup page turn startup apps on and off and the live "
                                                "page close apps (default: read-only)"),
        notify: bool = typer.Option(False, "--notify", help="Windows toast for RAM pressure, leaks, spikes and kernel growth"),
        idle_exit: float = typer.Option(0.0, "--idle-exit", min=0.0,
                                        help="Stop after this many minutes with no page open and no request "
                                             "(0 = run until Ctrl+C; the app launcher uses 30)"),
    ):
        """Live monitor over HTTP: health, temp growth per family, orphans, events, startup apps.
        Read-only unless --allow-changes is given."""
        import threading

        from yuma.notify import toast
        from yuma.serve import LiveState, make_server

        pol = _policy(console)
        from yuma.startup_ops import scan_with_history
        state = LiveState(pol, interval=interval, allow_changes=allow_changes, notify=toast if notify else None,
                          startup_fn=(lambda st: scan_with_history(st, unused_days=pol.startup_unused_days))
                          if IS_WINDOWS else None)
        from yuma.bootperf import probe_in_background
        probe_in_background()
        try:
            srv = make_server(state, host, port, allow_host)
        except ValueError as e:
            console.print(f"[red]{e}[/red]")
            raise typer.Exit(2)
        except OSError as e:
            console.print(f"[red]Cannot listen on {host}:{port}: {e}[/red]")
            raise typer.Exit(1)
        if host not in ("127.0.0.1", "localhost", "::1"):
            console.print(f"[yellow]Bound to {host}: anyone who can reach this port sees your temp file names "
                          f"and process list. There is no login.[/yellow]")
        if 6665 <= port <= 6669:
            console.print(f"[yellow]Port {port} is on the browser block list (IRC ports): Chrome, Edge and Firefox "
                          f"refuse to open it. Use curl, or `--port` with another number.[/yellow]")
        threading.Thread(target=state.run, daemon=True).start()
        url = f"http://{'localhost' if host in ('127.0.0.1', '0.0.0.0') else host}:{port}/"
        console.print(f"yuma live at {url}  ({'changes allowed' if allow_changes else 'read-only'}, "
                      f"startup apps at {url}startup, Ctrl+C to stop)")
        if allow_changes and not is_admin():
            console.print("[yellow]Not elevated: machine-wide startup entries, services and system tasks "
                          "will be shown but locked.[/yellow]")
        if show:
            # Launch browser shortly AFTER serve_forever() enters accept() so it never races startup.
            threading.Timer(0.2, open_in_default_app, args=(url,)).start()
        if idle_exit > 0:
            def watchdog() -> None:
                while not state.stop.wait(15.0):
                    if state.idle_for() >= idle_exit * 60:
                        srv.shutdown()  # serve_forever() returns; the finally below cleans up
                        return

            threading.Thread(target=watchdog, daemon=True).start()
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            console.print("Stopped.")
        finally:
            state.shutdown()
            srv.server_close()

    @app.command("pause")
    def pause_cmd(reason: str = typer.Argument("", help="Why (shown in `yuma policy`)")):
        """Kill switch: stop all automatic actions. Observation and alerts continue."""
        pause(reason)
        console.print("[yellow]Paused.[/yellow] Automatic kill/quarantine/delete disabled. `yuma resume` to lift.")
        out.done("paused: automatic actions disabled", paused=True, reason=reason)

    @app.command("resume")
    def resume_cmd():
        """Lift the kill switch."""
        was = resume()
        console.print("Resumed." if was else "Was not paused.")
        out.done("resumed" if was else "was not paused", paused=False, was_paused=was)

    @app.command("doctor")
    def doctor_cmd():
        """Self-check: DB integrity & WAL size, quarantine, stale sandboxes, policy, kill switch, elevation."""
        from yuma.doctor import run_doctor

        with console.status("Running yuma self-diagnostics..."):
            checks = run_doctor()
        styles = {"ok": "green", "warn": "yellow", "bad": "red"}
        t = Table(title="yuma doctor")
        t.add_column("Check")
        t.add_column("Status")
        t.add_column("Detail", overflow="fold")
        for c in checks:
            st = styles.get(c.status, "")
            t.add_row(c.name, f"[{st}]{c.status}[/{st}]", c.detail)
        console.print(t)
        bad = [c for c in checks if c.status == "bad"]
        warns = [c for c in checks if c.status == "warn"]
        summary = (f"doctor: {len(checks)} checks, {len(bad)} failed, {len(warns)} warning(s)"
                   if bad or warns else f"doctor: all {len(checks)} checks ok")
        out.done(summary, checks=[c.to_dict() for c in checks], failed=len(bad), warnings=len(warns))
        if bad:
            raise typer.Exit(1)
