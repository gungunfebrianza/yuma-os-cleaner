"""yuma CLI - safe temp cleaner and performance optimizer for Windows, macOS and Linux."""
import os
import shutil
import sys
import time
from datetime import datetime

import typer
from yuma.out import LazyConsole as Console
from yuma.out import Table

from yuma.admin import is_admin
from yuma import autocli, complete, devcache, diskcli, morecli, out, startup_cli
from yuma.audit import AuditLogger
from yuma.cleaner import CleanPlan, clean_target
from yuma.paths import app_dir
from yuma import platforms
from yuma.quarantine import Quarantine, list_runs, purge, run_summary
from yuma.runlog import record_clean
from yuma.store import Store
from yuma.targets import resolve_targets

_LAZY_SUBMODS = {"hibernate", "scratch", "optimizer"}


def __getattr__(name: str):
    if name in _LAZY_SUBMODS:
        import importlib
        mod = importlib.import_module(f"yuma.{name}")
        globals()[name] = mod
        return mod
    raise AttributeError(f"module 'yuma.cli' has no attribute {name!r}")

app = typer.Typer(help="yuma - safe temp cleaner and performance optimizer for Windows, macOS and Linux. "
                       "Run it with no command for free space, its trend and what to do next.")
console = Console()
out.register(console, startup_cli.console)


@app.callback(invoke_without_command=True)
def _root(ctx: typer.Context) -> None:
    out.begin()
    if ctx.invoked_subcommand is None:
        morecli.run_home(console)


autocli.register(app, console)
diskcli.register(app, console)
morecli.register(app, console)
app.add_typer(startup_cli.app, name="startup", hidden=not platforms.IS_WINDOWS)


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def _load_excludes(cli_excludes: list[str] | None) -> list[str]:
    """CLI --exclude values plus one glob per line from exclude.txt in yuma's folder
    (%LOCALAPPDATA%/yuma on Windows, ~/Library/Application Support/yuma on macOS)."""
    patterns = list(cli_excludes or [])
    cfg = app_dir() / "exclude.txt"
    if cfg.exists():
        for line in cfg.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    return patterns


def _date(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


def _ago(ts: float) -> str:
    """Time since ts, short: 40m, 5h, 3d."""
    s = max(0.0, datetime.now().timestamp() - ts)
    return f"{s / 60:.0f}m" if s < 3600 else f"{s / 3600:.0f}h" if s < 86400 else f"{s / 86400:.0f}d"


EXCLUDE_OPT = typer.Option(
    None, "--exclude",
    help="Glob to skip (repeatable). No backslash = match any folder/file name, e.g. 'hnsw_repro_*'",
)


def _last_run(name: str) -> dict | None:
    try:
        with Store() as st:
            return st.last_run(name)
    except Exception:  # noqa: BLE001  an ETA is a nicety
        return None


def eta_text(scanned: int, elapsed: float, last: dict | None) -> str:
    """"~40s left (last run: 251,204 files)" from the previous run of the same target; "" without one."""
    if not last or not last.get("scanned") or scanned <= 0 or elapsed <= 0:
        return ""
    total = int(last["scanned"])
    if scanned >= total:
        return f" · past last run's {total:,} files"
    left = (total - scanned) / (scanned / elapsed)
    return f" · ~{left:.0f}s left" if left < 120 else f" · ~{left / 60:.0f} min left"


def _run_target(target, label: str, **kwargs):
    """clean_target under a spinner showing live file count, bytes, throughput, and an ETA from the last run."""
    t0 = time.perf_counter()
    last = _last_run(target.name)
    hint = f" (last run walked {last['scanned']:,} files in {last['duration_s']:.0f}s)" if last else ""
    with console.status(f"{label} {target.name}...{hint}") as status:
        def progress(r):
            dt = max(time.perf_counter() - t0, 0.001)
            rate = r.scanned / dt
            status.update(
                f"{label} {target.name}: {r.scanned:,} files · {_human_size(r.bytes_freed)} · {rate:,.0f}/s"
                + eta_text(r.scanned, dt, last)
            )
        return clean_target(target, progress=progress, **kwargs)


def _print_locked(result, limit: int = 10) -> None:
    if not result.locked_top:
        return
    lt = Table(title=f"{result.target}: {result.skipped_locked:,} locked files not removed "
                     f"({_human_size(result.locked_bytes)}), biggest {min(limit, len(result.locked_top))}")
    lt.add_column("File", overflow="fold")
    lt.add_column("Size", justify="right")
    lt.add_column("Why")
    for item in result.locked_top[:limit]:
        lt.add_row(item["path"], _human_size(item["size"]), item["reason"])
    console.print(lt)


def _record(result, *, workers: int, dry_run: bool, quarantine_run: str | None = None,
            store: Store | None = None) -> None:
    """Store the run for `yuma report`. History is a convenience: a DB problem never breaks a clean."""
    try:
        if store is not None:
            record_clean(store, result, workers=workers, source="clean", dry_run=dry_run,
                         quarantine_run=quarantine_run)
        else:
            with Store() as st:
                record_clean(st, result, workers=workers, source="clean", dry_run=dry_run,
                             quarantine_run=quarantine_run)
    except Exception as e:  # noqa: BLE001
        console.print(f"[dim]run history not saved: {e}[/dim]")


def _print_explain(results, min_age_days: float) -> None:
    """Print human-friendly breakdown of why files were kept (--explain)."""
    now = time.time()
    cutoff = now - min_age_days * 86400
    for r in results:
        parts = []
        if r.skipped_locked:
            top_reasons = ", ".join(f"{os.path.basename(it['path'])} ({it['reason']})" for it in r.locked_top[:2])
            parts.append(f"{_human_size(r.locked_bytes)} locked ({r.skipped_locked:,} files"
                         + (f": {top_reasons}" if top_reasons else "") + ")")
        if r.skipped_age:
            soon = ""
            if r.skipped_age_nearest:
                hrs = max(0.0, (r.skipped_age_nearest - cutoff) / 3600)
                soon = f", earliest eligible in {hrs:.1f}h" if hrs < 48 else f", earliest eligible in {hrs / 24:.1f}d"
            parts.append(f"{_human_size(r.skipped_age_bytes)} younger than {min_age_days:g}d "
                         f"({r.skipped_age:,} files{soon})")
        if r.skipped_excluded:
            parts.append(f"{r.skipped_excluded:,} excluded by pattern/ownership")
        if r.skipped_links:
            parts.append(f"{r.skipped_links:,} symlink/junction skipped for safety")
        if parts:
            console.print(f"[dim]Kept in {r.target}: " + "; ".join(parts) + "[/dim]")


def _filter_admin(targets, allow_admin: bool):
    usable, blocked = [], []
    for t in targets:
        if t.requires_admin and not allow_admin:
            blocked.append(t)
        else:
            usable.append(t)
    return usable, blocked


@app.command()
def scan(
    target: str = typer.Option("all", "--target", help="Comma-separated target names, or 'all'",
                               autocompletion=complete.targets),
    min_age_days: int = typer.Option(7, "--min-age-days", help="Only count files older than this"),
    exclude: list[str] = EXCLUDE_OPT,
    top: int = typer.Option(10, "--top", help="Show the N biggest subfolders per target (0 = off)"),
    as_json: bool = typer.Option(False, "--json", help="Print machine-readable JSON only (for scheduled tasks)"),
    record: bool = typer.Option(True, "--record/--no-record", help="Save the scan in the history DB"),
    explain: bool = typer.Option(False, "--explain", help="Explain why files were kept (age, excludes, links)"),
):
    """Dry-run report: what would be deleted, without deleting anything."""
    excludes = _load_excludes(exclude)
    try:
        targets = resolve_targets(target)
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)

    usable, blocked = _filter_admin(targets, is_admin())
    if as_json:
        out.set_mode("json")
    if blocked:
        console.print(
            f"[yellow]Skipping (needs admin):[/yellow] {', '.join(t.name for t in blocked)} "
            f"[dim](re-run from an elevated terminal to include)[/dim]"
        )

    table = Table(title="[cyan]yuma scan (dry-run)[/cyan]")
    table.add_column("Target")
    table.add_column("Files", justify="right")
    table.add_column("Would free", justify="right")
    table.add_column("Locked/errors", justify="right")

    total_bytes = 0
    results = []
    store = Store() if record else None
    try:
        for t in usable:
            result = _run_target(t, "Scanning", min_age_days=min_age_days, dry_run=True, excludes=excludes)
            results.append(result)
            if record:
                _record(result, workers=1, dry_run=True, store=store)
            total_bytes += result.bytes_freed
            table.add_row(t.name, str(result.deleted), _human_size(result.bytes_freed), str(len(result.errors)))
    finally:
        if store is not None:
            store.close()

    console.print(table)
    if explain:
        _print_explain(results, min_age_days)
    for r in results:
        console.print(f"[dim]{r.target} roots: {', '.join(r.roots) or '(none found)'}[/dim]")
        if r.skipped_links or r.skipped_excluded:
            console.print(
                f"[dim]{r.target}: skipped {r.skipped_links} junction/symlink, "
                f"{r.skipped_excluded} excluded[/dim]"
            )
        if top and r.breakdown:
            bt = Table(title=f"{r.target}: biggest subfolders")
            bt.add_column("Subfolder")
            bt.add_column("Files", justify="right")
            bt.add_column("Size", justify="right")
            bt.add_column("Oldest")
            bt.add_column("Newest")
            ranked = sorted(r.breakdown.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:top]
            for name, b in ranked:
                bt.add_row(name, str(b["count"]), _human_size(b["bytes"]), _date(b["oldest"]), _date(b["newest"]))
            console.print(bt)
    console.print(f"[bold]Total recoverable:[/bold] {_human_size(total_bytes)}")
    rows = [{"target": r.target, "files": r.deleted, "bytes": r.bytes_freed, "scanned": r.scanned,
             "skipped_age": r.skipped_age, "skipped_excluded": r.skipped_excluded, "skipped_links": r.skipped_links,
             "errors": len(r.errors), "roots": r.roots, "duration_s": round(r.duration_s, 2),
             "biggest": [[n, b["bytes"], int(b["newest"])] for n, b in
                         sorted(r.breakdown.items(), key=lambda kv: -kv[1]["bytes"])[:top]]} for r in results]
    out.done(f"scan: {_human_size(total_bytes)} older than {min_age_days}d in "
             + ", ".join(f"{r.target} {_human_size(r.bytes_freed)}" for r in results),
             ts=datetime.now().isoformat(timespec="seconds"), min_age_days=min_age_days,
             skipped_admin=[t.name for t in blocked], targets=rows, total_bytes=total_bytes)
    if any(r.target == "temp" for r in results):
        console.print("[dim]Not in this scan: Claude Code session scratch (`yuma scratch`) and "
                      "package-manager caches (`yuma caches`).[/dim]")
        if platforms.IS_WINDOWS:
            from yuma import hibernate
            hib = hibernate.file_size(hibernate.hiberfil_path())
            if hib:
                console.print(f"[dim]Hibernation file: {_human_size(hib)} (`yuma hibernate` to turn it off or "
                              f"shrink it).[/dim]")


@app.command()
def clean(
    target: str = typer.Option("all", "--target", help="Comma-separated target names, or 'all'",
                               autocompletion=complete.targets),
    min_age_days: int = typer.Option(7, "--min-age-days", help="Only delete files older than this"),
    execute: bool = typer.Option(False, "--execute", help="Actually delete files (default is dry-run)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    exclude: list[str] = EXCLUDE_OPT,
    quarantine: bool = typer.Option(
        False, "--quarantine",
        help="Move files to a holding folder instead of deleting (undo with 'yuma restore')",
    ),
    keep_days: int = typer.Option(14, "--keep-days", help="With --quarantine: purge older quarantine runs"),
    prune: bool = typer.Option(True, "--prune/--no-prune", help="Remove folders left empty after cleaning"),
    workers: int = typer.Option(8, "--workers", min=1, help="Parallel delete threads"),
    all_users: bool = typer.Option(False, "--all-users",
                                   help="Linux/macOS, as root: also other users' old files in a shared temp "
                                        "folder such as /tmp (default: only the files of the user running yuma)"),
    explain: bool = typer.Option(False, "--explain", help="Explain why files were kept (locked, age, excludes, links)"),
):
    """Clean target(s). Dry-run unless --execute is passed."""
    if execute:
        out.require_yes(yes, "delete files")
    excludes = _load_excludes(exclude)
    try:
        targets = resolve_targets(target)
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    if all_users:
        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            console.print("[red]--all-users needs root (sudo) on Linux or macOS: other users' files cannot be "
                          "removed otherwise.[/red]")
            raise typer.Exit(1)
        import dataclasses

        targets = [dataclasses.replace(t, own_only=False) for t in targets]

    usable, blocked = _filter_admin(targets, is_admin())
    if blocked:
        console.print(
            f"[yellow]Skipping (needs admin):[/yellow] {', '.join(t.name for t in blocked)} "
            f"[dim](re-run from an elevated terminal to include)[/dim]"
        )

    dry_run = not execute
    plans: dict[str, CleanPlan] = {}
    if execute and not yes:
        verb = "Move to quarantine" if quarantine else "Permanently delete"
        total_files = total_size = 0
        for t in usable:
            plan = CleanPlan()
            pre = _run_target(t, "Previewing", min_age_days=min_age_days, dry_run=True,
                              excludes=excludes, prune_empty=prune, collect_plan=plan)
            plans[t.name] = plan
            total_files += pre.deleted
            total_size += pre.bytes_freed
            console.print(
                f"  {t.name}: {pre.deleted:,} files, {_human_size(pre.bytes_freed)} "
                f"in {', '.join(pre.roots) or '(nothing found)'}"
            )
        if total_files == 0:
            console.print("Nothing to clean.")
            raise typer.Exit(0)
        confirmed = out.confirm(
            f"{verb} {total_files:,} files ({_human_size(total_size)}) older than {min_age_days} days?", yes
        )
        if not confirmed:
            console.print("Aborted.")
            raise typer.Exit(0)

    table_title = "[cyan]yuma clean (dry-run)[/cyan]" if dry_run else (
        "[yellow]yuma clean (quarantine)[/yellow]" if quarantine else "[red]yuma clean (permanent delete)[/red]"
    )
    table = Table(title=table_title)
    table.add_column("Target")
    table.add_column("Deleted", justify="right")
    table.add_column("Freed", justify="right")
    table.add_column("Locked", justify="right")
    table.add_column("Vanished", justify="right")
    table.add_column("Errors", justify="right")
    table.add_column("Empty dirs", justify="right")

    total_bytes = 0
    results = []
    drive = None
    free_before = None
    q = None
    audit_logger = None

    from yuma.fsio import state_lock
    clean_lock = state_lock("clean") if not dry_run else None
    if clean_lock is not None and not clean_lock.acquire_wait(timeout_s=10.0):
        out.fail("Another yuma clean or rescue is already running; wait for it to finish.")
    from yuma.owners import shared_index

    try:
        if not dry_run:
            audit_logger = AuditLogger()
            if quarantine:
                purged_runs, purged_bytes = purge(keep_days)
                if purged_runs:
                    console.print(f"Purged {purged_runs} old quarantine run(s), {_human_size(purged_bytes)}.")
                q = Quarantine()
            else:
                first_root = next((r for p in plans.values() for r in p.roots), None)
                drive = platforms.volume_of(first_root) if first_root else platforms.system_volume()
                try:
                    free_before = shutil.disk_usage(drive).free
                except OSError:
                    free_before = None

        with Store() as store, shared_index([r for p in plans.values() for r in p.roots]):
            for t in usable:
                result = _run_target(
                    t, "Cleaning", min_age_days=min_age_days, dry_run=dry_run, audit_logger=audit_logger,
                    excludes=excludes, quarantine=q, prune_empty=prune, workers=workers,
                    plan=plans.get(t.name) if not dry_run else None,
                )
                results.append(result)
                _record(result, workers=workers, dry_run=dry_run, quarantine_run=q.run_id if q else None, store=store)
                if result.skipped_links or result.skipped_excluded:
                    console.print(
                        f"[dim]{t.name}: skipped {result.skipped_links} junction/symlink, "
                        f"{result.skipped_excluded} excluded[/dim]"
                    )
                total_bytes += result.bytes_freed
                table.add_row(
                    t.name, str(result.deleted), _human_size(result.bytes_freed),
                    f"{result.skipped_locked:,}", f"{result.vanished:,}", str(len(result.errors)),
                    f"{result.pruned_dirs:,}",
                )
            if not dry_run and total_bytes > 0:
                if q is not None:
                    store.record_action("quarantine", f"clean quarantined {_human_size(total_bytes)} ({target})",
                                        target=q.run_id, reversible=True, undo_data={"run_id": q.run_id},
                                        bytes_quarantined=total_bytes)
                else:
                    store.record_action("clean", f"clean permanently deleted {_human_size(total_bytes)} ({target})",
                                        target=target, bytes_freed=total_bytes)
    finally:
        if audit_logger is not None:
            audit_logger.close()
        if clean_lock is not None:
            clean_lock.release()

    free_after = None
    if free_before is not None and drive is not None:
        try:
            free_after = shutil.disk_usage(drive).free
        except OSError:
            free_after = None

    console.print(table)
    if explain:
        _print_explain(results, min_age_days)
    for r in results:
        if not dry_run and r.gap_bytes:
            console.print(
                f"[dim]{r.target}: {_human_size(r.bytes_expected)} was eligible, {_human_size(r.bytes_freed)} freed. "
                f"Not freed: {_human_size(r.locked_bytes)} locked, {_human_size(r.vanished_bytes)} vanished "
                f"(deleted by someone else meanwhile), {_human_size(r.error_bytes)} errors.[/dim]"
            )
        if r.rewalked:
            console.print(f"[yellow]{r.target}: the preview listed too many files to keep in memory, so this "
                          f"run scanned again with the same age cutoff; its counts can differ from the "
                          f"preview.[/yellow]")
        _print_locked(r)
        for err in r.errors[:5]:
            console.print(f"[red]{err}[/red]")
    label = "Total quarantined" if q else "Total freed"
    console.print(f"[bold]{label}:[/bold] {_human_size(total_bytes)}")
    if not dry_run:
        from yuma.receipt import print_receipt

        locked_files = sum(r.skipped_locked for r in results)
        print_receipt(console, volume=drive, free_before=free_before, free_after=free_after,
                      parts={r.target: r.bytes_freed for r in results}, quarantined=q is not None,
                      stayed=[f"{locked_files:,} file(s) in use or changed ({_human_size(sum(r.locked_bytes for r in results))})"]
                      if locked_files else None,
                      undo=f"yuma restore {q.run_id}" if q else None, keep_days=keep_days)
    if dry_run:
        console.print(
            "[dim]Dry-run only. Re-run with `--execute --quarantine` (undo-able) or `--execute` to delete.[/dim]"
        )
    locked = sum(r.skipped_locked for r in results)
    out.done(f"clean: {'would free' if dry_run else label.split()[1]} {_human_size(total_bytes)}"
             + (f", {locked:,} locked ({_human_size(sum(r.locked_bytes for r in results))})" if locked else "")
             + (f"; undo: yuma restore {q.run_id}" if q else ""),
             dry_run=dry_run, total_bytes=total_bytes, quarantine_run=q.run_id if q else None,
             free_before=free_before, free_after=free_after,
             targets=[{"target": r.target, "files": r.deleted, "bytes": r.bytes_freed, "locked": r.skipped_locked,
                       "locked_bytes": r.locked_bytes, "errors": len(r.errors),
                       "locked_top": r.locked_top[:5]} for r in results])


@app.command(hidden=not platforms.IS_WINDOWS)
def optimize(
    startup: bool = typer.Option(False, "--startup", help="List startup (Run key) entries; `yuma startup` has the full view"),
    services: bool = typer.Option(False, "--services", help="List Windows services"),
    disable: str = typer.Option(None, "--disable", help="Startup item name to disable (needs --hive)"),
    hive: str = typer.Option("HKCU", "--hive", help="HKCU or HKLM, used with --disable"),
):
    """Read-only perf audit by default. Mutation only via explicit --disable + confirm."""
    platforms.require("Windows", "yuma optimize")
    if disable:
        if hive == "HKLM" and not is_admin():
            console.print("[red]Disabling an HKLM entry needs admin. Re-run elevated.[/red]")
            raise typer.Exit(1)
        confirmed = out.confirm(f"Disable startup item '{disable}' ({hive})? (reversible: yuma startup undo)", False)
        if not confirmed:
            console.print("Aborted.")
            raise typer.Exit(0)
        from yuma.startup import WinBackend, scan
        from yuma.startup_ops import toggle
        with Store() as store:
            b = WinBackend()
            scope = "user" if hive == "HKCU" else "machine"
            hits = [i for i in scan(b, deep=False) if i.source == "run" and i.scope == scope
                    and i.name.lower() == disable.lower()]
            if not hits:
                console.print(f"[red]No {hive} Run entry named '{disable}'. See `yuma startup list`.[/red]")
                raise typer.Exit(1)
            res = toggle(store, b, hits[0], False, via="optimize")
        console.print(f"[{'green' if res.ok else 'red'}]{res.message}[/]")
        raise typer.Exit(0 if res.ok else 1)

    if not startup and not services:
        startup = services = True

    if startup:
        from yuma.optimizer import list_startup_items
        table = Table(title="Startup items")
        table.add_column("Name")
        table.add_column("Hive")
        table.add_column("Command")
        for item in list_startup_items():
            table.add_row(item["name"], item["hive"], item["command"])
        console.print(table)

    if services:
        from yuma.optimizer import list_services
        table = Table(title="Services")
        table.add_column("Name")
        table.add_column("Status")
        table.add_column("Start type")
        for svc in list_services():
            table.add_row(svc["name"], svc["status"], svc["start_type"])
        console.print(table)


@app.command("scratch")
def scratch_cmd(
    min_age_days: int = typer.Option(3, "--min-age-days", help="Only sessions with nothing written for this long"),
    min_idle_hours: float = typer.Option(None, "--min-idle-hours",
                                         help="Idle window in hours instead of days (e.g. 1 on a full disk)"),
    project: list[str] = typer.Option(None, "--project", help="Only this project: name (amso) or glob; repeatable",
                                      autocompletion=complete.projects),
    session: list[str] = typer.Option(None, "--session", help="Only sessions whose id starts with this; repeatable",
                                      autocompletion=complete.sessions),
    exclude_session: list[str] = typer.Option(None, "--exclude-session", help="Keep sessions starting with this",
                                              autocompletion=complete.sessions),
    top: int = typer.Option(25, "--top", help="Sessions listed, biggest first (0 = all)"),
    execute: bool = typer.Option(False, "--execute", help="Actually remove sessions (default is dry-run)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    quarantine: bool = typer.Option(
        False, "--quarantine",
        help="Move files to a holding folder instead of deleting (undo with 'yuma restore')",
    ),
    keep_days: int = typer.Option(14, "--keep-days", help="With --quarantine: purge older quarantine runs"),
    workers: int = typer.Option(8, "--workers", min=1, help="Parallel delete threads"),
):
    """Claude Code session scratch (temp folder/claude): remove whole idle sessions. Dry-run unless --execute.

    A session in use (a process has its newest files open or works inside it) is never removed."""
    from yuma import scratch
    from yuma.live import processes

    if execute:
        out.require_yes(yes, "remove Claude Code sessions")
    root = scratch.scratch_root()
    if root is None:
        console.print("No Claude Code scratch folder in the temp folder.")
        out.done("no Claude Code scratch folder", sessions=[])
        return
    with console.status("Measuring Claude Code sessions..."):
        found = scratch.find_sessions(root)
        chosen = scratch.select(found, project, session, exclude_session)
        scratch.mark_live(chosen, processes())
    idle, active = scratch.split(chosen, min_age_days, min_idle_hours=min_idle_hours)
    window = f"{min_idle_hours:g}h" if min_idle_hours is not None else f"{min_age_days}d"
    idle_ids = {s.path for s in idle}

    def state(s) -> str:
        if s.live:
            return "live: " + ", ".join(s.users[:2])
        return "idle" if s.path in idle_ids else "recent"

    ranked = sorted(chosen, key=lambda s: -s.bytes)
    table = Table(title=f"Claude Code sessions in {root} (idle = nothing written for {window}, not in use)")
    table.add_column("Session")
    table.add_column("Project", overflow="fold")
    table.add_column("Size", justify="right")
    table.add_column("Last write", justify="right")
    table.add_column("State", overflow="fold")
    table.add_column("Biggest part", overflow="fold")
    for s in ranked[:top or None]:
        big = ", ".join(f"{p} {_human_size(b)}" for p, b in s.biggest(1))
        table.add_row(s.id[:8], s.project, _human_size(s.bytes), _ago(s.last_active), state(s), big)
    if chosen:
        console.print(table)
    if top and len(ranked) > top:
        console.print(f"[dim]...and {len(ranked) - top} smaller session(s) (--top 0 lists all)[/dim]")
    idle_bytes = sum(s.bytes for s in idle)
    live = [s for s in chosen if s.live]
    summary = (f"scratch: {len(idle)} idle session(s) {_human_size(idle_bytes)}; kept {len(active)} "
               f"({_human_size(sum(s.bytes for s in active))}), {len(live)} in use")
    console.print(summary + (f" [dim](filtered: {len(chosen)} of {len(found)} sessions)[/dim]"
                             if len(chosen) != len(found) else "") + ". Non-session folders are never touched.")
    data = {"root": root, "window": window, "idle_bytes": idle_bytes, "sessions": [
        {"id": s.id, "project": s.project, "bytes": s.bytes, "files": s.files, "last_write": int(s.last_active),
         "state": "live" if s.live else ("idle" if s.path in idle_ids else "recent"), "users": s.users,
         "biggest": s.biggest(2)} for s in ranked]}
    if not idle or not execute:
        if idle:
            console.print("[dim]Dry-run only. Re-run with --execute to remove the idle sessions.[/dim]")
        else:
            console.print("Nothing to clean.")
        out.done(summary + ("" if execute or not idle else "; dry-run"), **data)
        return
    verb = "Move to quarantine" if quarantine else "Permanently delete"
    if not out.confirm(f"{verb} {len(idle)} Claude Code session(s) ({_human_size(idle_bytes)}) idle for {window}+?",
                       yes):
        console.print("Aborted.")
        raise typer.Exit(0)

    q = None
    if quarantine:
        purged_runs, purged_bytes = purge(keep_days)
        if purged_runs:
            console.print(f"Purged {purged_runs} old quarantine run(s), {_human_size(purged_bytes)}.")
        q = Quarantine()
    # The age filter applies per file as well, so a session revived since the scan keeps its new files.
    age_days = min_idle_hours / 24 if min_idle_hours is not None else min_age_days
    from yuma.receipt import free_of, print_receipt

    vol = platforms.volume_of(root)
    free_before = free_of(vol)
    result = _run_target(scratch.target_for(idle), "Cleaning", min_age_days=age_days, dry_run=False,
                         audit_logger=AuditLogger(), quarantine=q, workers=workers)
    removed = scratch.remove_emptied(idle)
    _record(result, workers=workers, dry_run=False, quarantine_run=q.run_id if q else None)
    console.print(f"{removed} of {len(idle)} session folder(s) removed, {result.deleted:,} files.")
    _print_locked(result)
    for err in result.errors[:5]:
        console.print(f"[red]{err}[/red]")
    console.print(f"[bold]{'Total quarantined' if q else 'Total freed'}:[/bold] {_human_size(result.bytes_freed)}")
    print_receipt(console, volume=vol, free_before=free_before, free_after=free_of(vol),
                  parts={"scratch": result.bytes_freed}, quarantined=q is not None,
                  stayed=([f"{len(live)} session(s) in use"] if live else [])
                  + ([f"{result.skipped_locked:,} file(s) open or changed"] if result.skipped_locked else []),
                  undo=f"yuma restore {q.run_id}" if q else None, keep_days=keep_days)
    out.done(f"scratch: removed {removed} of {len(idle)} session(s), {'quarantined' if q else 'freed'} "
             f"{_human_size(result.bytes_freed)}" + (f", {result.skipped_locked} locked" if result.skipped_locked else ""),
             freed=result.bytes_freed, removed=removed, locked=result.skipped_locked,
             quarantine_run=q.run_id if q else None, **data)


@app.command("caches")
def caches_cmd(
    only: str = typer.Option(None, "--only", help=f"Comma-separated: {', '.join(devcache.CACHES)} (default all)",
                             autocompletion=complete.caches),
    execute: bool = typer.Option(False, "--execute", help="Actually clear (default only shows sizes)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
):
    """Package-manager and dev-tool caches (npm, pip, uv, pnpm, yarn, go, conda, poetry, docker build cache...),
    cleared by each tool's own command."""
    if execute:
        out.require_yes(yes, "clear package caches")
    try:
        chosen = devcache.select(only)
    except ValueError as e:
        out.fail(str(e))
    with console.status("Measuring caches..."):
        found = devcache.survey(chosen)
        stores = devcache.survey(list(devcache.ML_STORES.values()) + list(devcache.DEV_STORES.values())) if not only else []
    if not found and not stores:
        console.print("No package-manager caches found.")
        out.done("caches: none found", caches=[])
        return

    table = Table(title="Package-manager caches")
    table.add_column("Cache")
    table.add_column("Folder", overflow="fold")
    table.add_column("Size", justify="right")
    table.add_column("Cleared with")
    for s in found:
        how = f"{s.cache.tool} {' '.join(s.cache.clear_args)}" if s.tool_path else "[dim]tool not installed, skipped[/dim]"
        if s.cache.note and s.tool_path:
            how += f" [dim]({s.cache.note})[/dim]"
        table.add_row(s.cache.name, s.path, _human_size(s.bytes), how)
    for s in stores:
        table.add_row(s.cache.name, s.path, _human_size(s.bytes), f"[dim]not cleared by yuma: {s.cache.note}[/dim]")
    console.print(table)
    todo = [s for s in found if s.clearable]
    total = sum(s.bytes for s in todo)
    listing = [{"cache": s.cache.name, "path": s.path, "bytes": s.bytes, "clearable": s.clearable}
               for s in found + stores]
    if not todo or not execute:
        if todo:
            console.print(f"[dim]Up to {_human_size(total)}. Re-run with --execute to clear. Packages download "
                          f"again the next time a project needs them.[/dim]")
        else:
            console.print("Nothing to clear.")
        out.done(f"caches: {_human_size(total)} clearable ("
                 + ", ".join(f"{s.cache.name} {_human_size(s.bytes)}" for s in todo) + ")", total=total, caches=listing)
        return
    if not out.confirm(
            f"Clear {len(todo)} cache(s) ({_human_size(total)})? Packages download again when next needed. "
            f"Let running installs finish first.", yes):
        console.print("Aborted.")
        raise typer.Exit(0)

    from yuma.receipt import free_of, print_receipt

    vol = platforms.volume_of(todo[0].path)
    free_before = free_of(vol)
    with AuditLogger() as audit:
        res_table = Table(title="yuma caches")
        res_table.add_column("Cache")
        res_table.add_column("Before", justify="right")
        res_table.add_column("After", justify="right")
        res_table.add_column("Freed", justify="right")
        res_table.add_column("Result", overflow="fold")
        freed = 0
        per_cache: dict[str, int] = {}
        remaining = {s.cache.name for s in todo}
        names_str = ", ".join(s.cache.name for s in todo)
        with console.status(f"Clearing {len(todo)} cache(s): {names_str}...") as st:
            def _on_done(s: devcache.CacheStatus, _r: devcache.ClearResult) -> None:
                remaining.discard(s.cache.name)
                if remaining:
                    st.update(f"Clearing caches (still running: {', '.join(sorted(remaining))})...")

            results = devcache.clear_many(todo, pre_bytes={s.cache.name: s.bytes for s in todo}, on_done=_on_done)
        for s, r in zip(todo, results):
            freed += r.freed
            per_cache[r.name] = r.freed
            if r.freed:
                audit.log_delete(f"cache_{r.name}", s.path, r.freed)
            res_table.add_row(r.name, _human_size(r.bytes_before), _human_size(r.bytes_after), _human_size(r.freed),
                              r.detail if r.ok else f"[red]{r.detail}[/red]")
    console.print(res_table)
    console.print(f"[bold]Total freed:[/bold] {_human_size(freed)}")
    print_receipt(console, volume=vol, free_before=free_before, free_after=free_of(vol),
                  parts=per_cache)
    out.done(f"caches: freed {_human_size(freed)}", freed=freed, per_cache=per_cache, caches=listing)
    try:
        with Store() as store:
            store.add_event("cache_clear", f"cleared {len(todo)} package cache(s), freed {_human_size(freed)}",
                            data={"caches": [s.cache.name for s in todo], "bytes": freed})
            if freed:
                store.record_action("caches", f"cleared {len(todo)} package cache(s)",
                                    target=",".join(s.cache.name for s in todo), bytes_freed=freed)
    except Exception:  # noqa: BLE001  history only
        pass


@app.command("hibernate", hidden=not platforms.IS_WINDOWS)
def hibernate_cmd(
    mode: str = typer.Argument(None, help="off | reduced | full. Omit to show the current state."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
):
    """Hibernation file (hiberfil.sys): show its size, turn it off, or shrink it (keeps Fast Startup)."""
    from yuma import hibernate

    platforms.require("Windows", "yuma hibernate")
    if mode is not None:
        out.require_yes(yes, "change hibernation")
    st = hibernate.status()
    state = "off" if not st.enabled else f"on, {st.file_type} type"
    console.print(f"[bold]Hibernation:[/bold] {state}  |  [bold]Fast Startup:[/bold] "
                  f"{'on' if st.fast_startup else 'off'}  |  [bold]{st.path}:[/bold] "
                  f"{_human_size(st.bytes) if st.bytes else 'not present'}  |  RAM {_human_size(st.ram_bytes)}")
    if mode is None:
        table = Table(title="Choices (yuma hibernate <mode>)")
        table.add_column("Mode")
        table.add_column("File size", justify="right")
        table.add_column("Change", justify="right")
        table.add_column("What you get")
        for m, help_ in hibernate.MODE_HELP.items():
            est = st.estimate(m)
            mark = " [dim](current)[/dim]" if (m == st.file_type or (m == "off" and not st.enabled)) else ""
            table.add_row(m + mark, ("~" if m != "off" and est != st.bytes else "") + _human_size(est),
                          f"{'-' if est < st.bytes else '+'}{_human_size(abs(est - st.bytes))}" if est != st.bytes else "",
                          help_)
        console.print(table)
        console.print("[dim]Changing it needs administrator rights: without them Windows shows one UAC prompt.[/dim]")
        out.done(f"hibernation {state}, hiberfil.sys {_human_size(st.bytes) if st.bytes else 'not present'}",
                 enabled=st.enabled, type=st.file_type, fast_startup=st.fast_startup, bytes=st.bytes,
                 estimates={m: st.estimate(m) for m in hibernate.MODES})
        return

    mode = {"on": "full"}.get(mode.lower(), mode.lower())
    if mode not in hibernate.MODES:
        out.fail(f"Unknown mode {mode!r}. Use one of: {', '.join(hibernate.MODES)}")
    if mode == st.file_type or (mode == "off" and not st.enabled):
        console.print(f"Already {mode}. Nothing to do.")
        out.done(f"hibernation already {mode}", bytes=st.bytes)
        return
    est = st.estimate(mode)
    change = f"frees ~{_human_size(st.bytes - est)}" if est < st.bytes else f"uses ~{_human_size(est - st.bytes)} more"
    if not out.confirm(f"Switch hibernation to {mode} ({hibernate.MODE_HELP[mode]}), {change}?", yes):
        console.print("Aborted.")
        raise typer.Exit(0)
    admin = is_admin()
    if not admin:
        console.print("[dim]Not elevated: Windows will ask for administrator permission.[/dim]")
    with console.status(f"Running {' && '.join('powercfg ' + ' '.join(a) for a in hibernate.MODES[mode])}..."):
        ok, detail = hibernate.apply(mode, admin=admin)
    after = hibernate.status()
    if not ok:
        out.fail(f"Failed: {detail}")
    freed = st.bytes - after.bytes
    console.print(f"[green]Hibernation {'off' if not after.enabled else after.file_type}[/green], Fast Startup "
                  f"{'on' if after.fast_startup else 'off'}. {after.path}: "
                  f"{_human_size(after.bytes) if after.bytes else 'gone'} "
                  f"({'freed ' + _human_size(freed) if freed >= 0 else 'grew ' + _human_size(-freed)}).")
    console.print(f"[dim]Undo: yuma hibernate {st.file_type if st.file_type in hibernate.MODES else 'full'}[/dim]")
    out.done(f"hibernation {mode}: hiberfil.sys {_human_size(after.bytes)}, freed {_human_size(max(freed, 0))}",
             freed=freed, bytes=after.bytes)
    if freed > 0:
        audit = AuditLogger()
        audit.log_delete("hiberfil", after.path, freed)
        audit.flush()
    try:
        with Store() as store:
            prev_m = st.file_type if st.file_type in hibernate.MODES else "full"
            store.add_event("hibernate", f"hibernation {st.file_type} -> {mode}, file {_human_size(st.bytes)} -> "
                                         f"{_human_size(after.bytes)}",
                            data={"from": st.file_type, "to": mode, "bytes": max(freed, 0),
                                  "bytes_before": st.bytes, "bytes_after": after.bytes})
            store.record_action("hibernate", f"hibernation {prev_m} -> {mode}", target="hiberfil.sys",
                                reversible=True, undo_data={"previous_mode": prev_m},
                                bytes_freed=max(freed, 0))
    except Exception:  # noqa: BLE001  history only
        pass


@app.command("restore")
def restore_cmd(
    run: str = typer.Argument(None, help="Quarantine run id. Omit to list runs.", autocompletion=complete.quarantine_runs),
    match: str = typer.Option(None, "--match", help="Only restore files matching this glob (e.g. '*.log')"),
    list_files: bool = typer.Option(False, "--list", help="List files inside this run without restoring"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview what would be restored without moving files"),
    to_dir: str = typer.Option(None, "--to", help="Restore into an alternate directory instead of original paths"),
):
    """List quarantine runs, inspect a run's files, or selectively restore files."""
    from yuma.quarantine import list_run_entries

    if run is None:
        with console.status("Listing quarantine runs..."):
            runs = list_runs()
            summaries = [run_summary(r) for r in runs]
        if not summaries:
            console.print("No quarantine runs.")
            out.done("restore: no quarantine runs", runs=[])
            return
        table = Table(title="Quarantine runs")
        table.add_column("Run")
        table.add_column("Files", justify="right")
        table.add_column("Size", justify="right")
        for info in summaries:
            table.add_row(info["run"], str(info["files"]), _human_size(info["bytes"]))
        console.print(table)
        console.print(f"[dim]Restore with: yuma restore {summaries[-1]['run']}[/dim]")
        out.done(f"restore: {len(summaries)} quarantine run(s)", runs=summaries)
        return
    if list_files:
        try:
            entries = list_run_entries(run, match=match)
        except (FileNotFoundError, ValueError) as e:
            out.fail(str(e))
        table = Table(title=f"Quarantine run {run}" + (f" matching {match}" if match else ""))
        table.add_column("Original path", overflow="fold")
        table.add_column("Size", justify="right")
        table.add_column("State")
        for e in entries[:100]:
            table.add_row(e["path"], _human_size(e.get("size", 0)), "stored" if e["present"] else "restored")
        console.print(table)
        out.done(f"restore --list: {len(entries)} file(s) in {run}", run=run, entries=entries[:200])
        return
    try:
        from yuma.quarantine import restore_detailed
        with console.status(f"{'Previewing' if dry_run else 'Restoring'} quarantine run {run}..."):
            restored, problems, restored_bytes = restore_detailed(run, match=match, dry_run=dry_run, to_dir=to_dir)
    except (FileNotFoundError, ValueError) as e:
        out.fail(str(e))
    verb = "Would restore" if dry_run else "Restored"
    console.print(f"[green]{verb} {restored} file(s) ({_human_size(restored_bytes)}).[/green]")
    if not dry_run:
        try:
            with Store() as store:
                store.add_event("restore", f"restored {restored} file(s) ({_human_size(restored_bytes)}) from {run}",
                                key=run, data={"files": restored, "bytes": restored_bytes,
                                               "problems": len(problems), "match": match})
            if restored:
                with AuditLogger() as alog:
                    alog.log_event("quarantine", restored, restored_bytes, action="restore")
        except Exception:  # noqa: BLE001  history only
            pass
    for p in problems[:20]:
        console.print(f"[yellow]{p}[/yellow]")
    if len(problems) > 20:
        console.print(f"[yellow]...and {len(problems) - 20} more[/yellow]")
    out.done(f"restore: {'would restore ' if dry_run else ''}{restored} file(s) from {run}"
             + (f", {len(problems)} skipped/problem(s)" if problems else ""),
             run=run, dry_run=dry_run, restored=restored, restored_bytes=restored_bytes, problems=problems)


@app.command("purge")
def purge_cmd(
    older_than_days: int = typer.Option(0, "--older-than-days", help="Only purge runs older than this (0 = all)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
):
    """Permanently delete quarantined files (this frees the disk space)."""
    out.require_yes(yes, "purge the quarantine")
    if not out.confirm("Permanently delete quarantined files? Restore is impossible afterwards.", yes):
        console.print("Aborted.")
        raise typer.Exit(0)
    with console.status("Purging quarantined files..."):
        runs, freed = purge(older_than_days)
    if freed > 0:
        try:
            with AuditLogger() as alog:
                alog.log_event("quarantine_purge", runs, freed, action="purge")
            with Store() as store:
                store.add_event("action", f"purged {runs} quarantine run(s), freed {_human_size(freed)}",
                                key="quarantine-purge", data={"runs": runs, "bytes": freed})
                store.record_action("purge", f"purged {runs} quarantine run(s)", target="quarantine",
                                    bytes_freed=freed)
        except Exception:  # noqa: BLE001
            pass
    console.print(f"Purged {runs} run(s), freed {_human_size(freed)}.")
    out.done(f"purge: {runs} run(s), freed {_human_size(freed)}", runs=runs, freed=freed)


@app.command()
def stats(last: int = typer.Option(30, "--last", help="Days of audit history to summarize")):
    """Summarize disk space freed (and quarantined) from the audit log."""
    logger = AuditLogger()
    entries = logger.read_since(last)
    if not entries:
        console.print(f"No audit entries in the last {last} days.")
        out.done(f"stats: nothing freed in the last {last} days", total=0, quarantined=0, targets={})
        return

    by_target: dict[str, dict] = {}
    quarantined_bytes = 0
    for e in entries:
        action = e.get("action")
        if action == "restore":
            quarantined_bytes = max(0, quarantined_bytes - e["size"])
            continue
        if e.get("quarantined") or action == "quarantine":
            quarantined_bytes += e["size"]
            continue
        if action == "purge":
            quarantined_bytes = max(0, quarantined_bytes - e["size"])
        b = by_target.setdefault(e["target"], {"count": 0, "bytes": 0})
        b["count"] += e["files"]
        b["bytes"] += e["size"]

    table = Table(title=f"yuma stats (last {last} days)")
    table.add_column("Target")
    table.add_column("Files deleted", justify="right")
    table.add_column("Freed", justify="right")

    total_bytes = 0
    for target_name, agg in sorted(by_target.items()):
        total_bytes += agg["bytes"]
        table.add_row(target_name, str(agg["count"]), _human_size(agg["bytes"]))

    if by_target:
        console.print(table)
    console.print(f"[bold]Total freed:[/bold] {_human_size(total_bytes)}")
    if quarantined_bytes:
        console.print(f"[dim]Quarantined (space freed upon purge): {_human_size(quarantined_bytes)}[/dim]")
    out.done(f"stats: freed {_human_size(total_bytes)} in {last} days"
             + (f" (+ {_human_size(quarantined_bytes)} quarantined)" if quarantined_bytes else ""),
             total=total_bytes, quarantined=quarantined_bytes, targets=by_target)


@app.command("history")
def history_cmd(
    limit: int = typer.Option(25, "--limit", help="Number of recent actions to show"),
    reversible: bool = typer.Option(False, "--reversible", help="Show only actions that can still be undone"),
):
    """Unified action history: every clean, rescue, quarantine, purge and setting yuma changed, newest first."""
    with Store() as store:
        rows = store.list_actions(limit=limit, reversible_only=reversible)
    if not rows:
        console.print("No recorded actions yet.")
        out.done("history: no actions", actions=[])
        return
    t = Table(title="yuma history (unified action ledger)")
    for col, just in (("ID", "right"), ("When", "left"), ("Kind", "left"), ("Summary", "left"), ("Undoable", "left")):
        t.add_column(col, justify=just, overflow="fold")
    for r in rows:
        when = datetime.fromtimestamp(r["ts"]).strftime("%m-%d %H:%M")
        state = "undone" if r["undone"] else ("yes" if r["reversible"] else "no")
        t.add_row(f"#{r['id']}", when, r["kind"], r["summary"], state)
    console.print(t)
    out.done(f"history: {len(rows)} action(s)", actions=rows)


@app.command("undo")
def undo_cmd(
    action_id: int = typer.Argument(None, help="Action ID from `yuma history` (default: latest reversible action)"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview what would be undone without changing anything"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
):
    """Universal undo: revert the latest (or specified) reversible action across all yuma subsystems."""
    from yuma.undo import undo_action

    if not dry_run:
        out.require_yes(yes, "undo an action")
    with Store() as store:
        preview = undo_action(store, action_id, dry_run=True)
        if not preview.ok:
            out.fail(preview.message)
        if dry_run:
            console.print(preview.message)
            out.done(preview.message, dry_run=True, action_id=preview.action_id, kind=preview.kind)
            return
        if not out.confirm(preview.message + "?", yes):
            console.print("Aborted.")
            raise typer.Exit(0)
        res = undo_action(store, preview.action_id, dry_run=False)
    if not res.ok:
        out.fail(res.message)
    console.print(f"[green]{res.message}[/green]")
    out.done(f"undo #{res.action_id}: {res.message}", action_id=res.action_id, kind=res.kind, ok=True)


def main():
    if not platforms.SUPPORTED:
        console.print(f"[red]yuma runs on Windows, macOS and Linux, not {platforms.NAME}.[/red]")
        raise SystemExit(1)
    from yuma.fsio import CorruptStateError

    sys.argv = out.setup(sys.argv, [console, startup_cli.console])
    try:
        app()
    except CorruptStateError as e:
        console.print(f"[red]{e}[/red]")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
