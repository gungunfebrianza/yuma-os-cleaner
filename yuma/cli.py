"""yuma CLI - safe Windows temp cleaner and performance optimizer."""
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from yuma.admin import is_admin
from yuma import autocli, startup_cli
from yuma.audit import AuditLogger
from yuma.cleaner import clean_target
from yuma.quarantine import Quarantine, list_runs, purge, restore, run_summary
from yuma.optimizer import list_services, list_startup_items
from yuma.runlog import record_clean
from yuma.store import Store
from yuma.targets import TARGET_REGISTRY, resolve_targets

app = typer.Typer(help="yuma - safe Windows temp cleaner and performance optimizer")
console = Console()
autocli.register(app, console)
app.add_typer(startup_cli.app, name="startup")


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def _load_excludes(cli_excludes: list[str] | None) -> list[str]:
    """CLI --exclude values plus one glob per line from %LOCALAPPDATA%/yuma/exclude.txt."""
    patterns = list(cli_excludes or [])
    cfg = Path(os.environ.get("LOCALAPPDATA", ".")) / "yuma" / "exclude.txt"
    if cfg.exists():
        for line in cfg.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    return patterns


def _date(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


EXCLUDE_OPT = typer.Option(
    None, "--exclude",
    help="Glob to skip (repeatable). No backslash = match any folder/file name, e.g. 'hnsw_repro_*'",
)


def _run_target(target, label: str, **kwargs):
    """clean_target under a spinner showing live file count."""
    with console.status(f"{label} {target.name}...") as status:
        def progress(r):
            status.update(f"{label} {target.name}: {r.scanned:,} files seen, {r.deleted:,} handled")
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


def _record(result, *, workers: int, dry_run: bool, quarantine_run: str | None = None) -> None:
    """Store the run for `yuma report`. History is a convenience: a DB problem never breaks a clean."""
    try:
        store = Store()
        record_clean(store, result, workers=workers, source="clean", dry_run=dry_run,
                     quarantine_run=quarantine_run)
        store.close()
    except Exception as e:  # noqa: BLE001
        console.print(f"[dim]run history not saved: {e}[/dim]")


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
    target: str = typer.Option("all", "--target", help="Comma-separated target names, or 'all'"),
    min_age_days: int = typer.Option(7, "--min-age-days", help="Only count files older than this"),
    exclude: list[str] = EXCLUDE_OPT,
    top: int = typer.Option(10, "--top", help="Show the N biggest subfolders per target (0 = off)"),
    as_json: bool = typer.Option(False, "--json", help="Print machine-readable JSON only (for scheduled tasks)"),
    record: bool = typer.Option(True, "--record/--no-record", help="Save the scan in the history DB"),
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
        out = []
        for t in usable:
            r = clean_target(t, min_age_days=min_age_days, dry_run=True, excludes=excludes)
            if record:
                _record(r, workers=1, dry_run=True)
            out.append({"target": r.target, "files": r.deleted, "bytes": r.bytes_freed, "scanned": r.scanned,
                        "skipped_age": r.skipped_age, "skipped_excluded": r.skipped_excluded,
                        "skipped_links": r.skipped_links, "errors": len(r.errors), "roots": r.roots,
                        "duration_s": round(r.duration_s, 2)})
        print(json.dumps({"ts": datetime.now().isoformat(timespec="seconds"), "min_age_days": min_age_days,
                          "skipped_admin": [t.name for t in blocked], "targets": out,
                          "total_bytes": sum(o["bytes"] for o in out)}, indent=2))
        return
    if blocked:
        console.print(f"[yellow]Skipping (needs admin):[/yellow] {', '.join(t.name for t in blocked)}")

    table = Table(title="yuma scan (dry-run)")
    table.add_column("Target")
    table.add_column("Files", justify="right")
    table.add_column("Would free", justify="right")
    table.add_column("Locked/errors", justify="right")

    total_bytes = 0
    results = []
    for t in usable:
        result = _run_target(t, "Scanning", min_age_days=min_age_days, dry_run=True, excludes=excludes)
        results.append(result)
        if record:
            _record(result, workers=1, dry_run=True)
        total_bytes += result.bytes_freed
        table.add_row(t.name, str(result.deleted), _human_size(result.bytes_freed), str(len(result.errors)))

    console.print(table)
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


@app.command()
def clean(
    target: str = typer.Option("all", "--target", help="Comma-separated target names, or 'all'"),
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
):
    """Clean target(s). Dry-run unless --execute is passed."""
    excludes = _load_excludes(exclude)
    try:
        targets = resolve_targets(target)
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)

    usable, blocked = _filter_admin(targets, is_admin())
    if blocked:
        console.print(f"[yellow]Skipping (needs admin):[/yellow] {', '.join(t.name for t in blocked)}")

    dry_run = not execute
    if execute and not yes:
        verb = "Move to quarantine" if quarantine else "Permanently delete"
        total_files = total_size = 0
        for t in usable:
            pre = _run_target(t, "Previewing", min_age_days=min_age_days, dry_run=True, excludes=excludes)
            total_files += pre.deleted
            total_size += pre.bytes_freed
            console.print(
                f"  {t.name}: {pre.deleted:,} files, {_human_size(pre.bytes_freed)} "
                f"in {', '.join(pre.roots) or '(nothing found)'}"
            )
        if total_files == 0:
            console.print("Nothing to clean.")
            raise typer.Exit(0)
        confirmed = typer.confirm(
            f"{verb} {total_files:,} files ({_human_size(total_size)}) older than {min_age_days} days?"
        )
        if not confirmed:
            console.print("Aborted.")
            raise typer.Exit(0)

    audit_logger = AuditLogger() if not dry_run else None
    q = None
    if quarantine and not dry_run:
        purged_runs, purged_bytes = purge(keep_days)
        if purged_runs:
            console.print(f"Purged {purged_runs} old quarantine run(s), {_human_size(purged_bytes)}.")
        q = Quarantine()

    table = Table(title="yuma clean" + (" (dry-run)" if dry_run else ""))
    table.add_column("Target")
    table.add_column("Deleted", justify="right")
    table.add_column("Freed", justify="right")
    table.add_column("Locked", justify="right")
    table.add_column("Vanished", justify="right")
    table.add_column("Errors", justify="right")
    table.add_column("Empty dirs", justify="right")

    total_bytes = 0
    results = []
    for t in usable:
        result = _run_target(
            t, "Cleaning", min_age_days=min_age_days, dry_run=dry_run, audit_logger=audit_logger,
            excludes=excludes, quarantine=q, prune_empty=prune, workers=workers,
        )
        results.append(result)
        _record(result, workers=workers, dry_run=dry_run, quarantine_run=q.run_id if q else None)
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

    console.print(table)
    for r in results:
        if not dry_run and r.gap_bytes:
            console.print(
                f"[dim]{r.target}: {_human_size(r.bytes_expected)} was eligible, {_human_size(r.bytes_freed)} freed. "
                f"Not freed: {_human_size(r.locked_bytes)} locked, {_human_size(r.vanished_bytes)} vanished "
                f"(deleted by someone else meanwhile), {_human_size(r.error_bytes)} errors.[/dim]"
            )
        _print_locked(r)
        for err in r.errors[:5]:
            console.print(f"[red]{err}[/red]")
    label = "Total quarantined" if q else "Total freed"
    console.print(f"[bold]{label}:[/bold] {_human_size(total_bytes)}")
    if q:
        console.print(
            f"Undo with: yuma restore {q.run_id}  (space is freed when the run is purged, "
            f"after {keep_days} days or via 'yuma purge')"
        )
    if dry_run:
        console.print("[dim]Dry-run only. Re-run with --execute to actually delete.[/dim]")


@app.command()
def optimize(
    startup: bool = typer.Option(False, "--startup", help="List startup (Run key) entries; `yuma startup` has the full view"),
    services: bool = typer.Option(False, "--services", help="List Windows services"),
    disable: str = typer.Option(None, "--disable", help="Startup item name to disable (needs --hive)"),
    hive: str = typer.Option("HKCU", "--hive", help="HKCU or HKLM, used with --disable"),
):
    """Read-only perf audit by default. Mutation only via explicit --disable + confirm."""
    if disable:
        if hive == "HKLM" and not is_admin():
            console.print("[red]Disabling an HKLM entry needs admin. Re-run elevated.[/red]")
            raise typer.Exit(1)
        confirmed = typer.confirm(f"Disable startup item '{disable}' ({hive})? (reversible: yuma startup undo)")
        if not confirmed:
            console.print("Aborted.")
            raise typer.Exit(0)
        from yuma.startup import WinBackend, scan
        from yuma.startup_ops import toggle
        store, b = Store(), WinBackend()
        try:
            scope = "user" if hive == "HKCU" else "machine"
            hits = [i for i in scan(b, deep=False) if i.source == "run" and i.scope == scope
                    and i.name.lower() == disable.lower()]
            if not hits:
                console.print(f"[red]No {hive} Run entry named '{disable}'. See `yuma startup list`.[/red]")
                raise typer.Exit(1)
            res = toggle(store, b, hits[0], False, via="optimize")
        finally:
            store.close()
        console.print(f"[{'green' if res.ok else 'red'}]{res.message}[/]")
        raise typer.Exit(0 if res.ok else 1)

    if not startup and not services:
        startup = services = True

    if startup:
        table = Table(title="Startup items")
        table.add_column("Name")
        table.add_column("Hive")
        table.add_column("Command")
        for item in list_startup_items():
            table.add_row(item["name"], item["hive"], item["command"])
        console.print(table)

    if services:
        table = Table(title="Services")
        table.add_column("Name")
        table.add_column("Status")
        table.add_column("Start type")
        for svc in list_services():
            table.add_row(svc["name"], svc["status"], svc["start_type"])
        console.print(table)


@app.command("restore")
def restore_cmd(
    run: str = typer.Argument(None, help="Quarantine run id. Omit to list runs."),
):
    """List quarantine runs, or restore one to the original paths."""
    if run is None:
        runs = list_runs()
        if not runs:
            console.print("No quarantine runs.")
            return
        table = Table(title="Quarantine runs")
        table.add_column("Run")
        table.add_column("Files", justify="right")
        table.add_column("Size", justify="right")
        for r in runs:
            info = run_summary(r)
            table.add_row(info["run"], str(info["files"]), _human_size(info["bytes"]))
        console.print(table)
        return
    try:
        restored, problems = restore(run)
    except FileNotFoundError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)
    console.print(f"[green]Restored {restored} file(s).[/green]")
    try:
        store = Store()
        store.add_event("restore", f"restored {restored} file(s) from {run}", key=run,
                        data={"files": restored, "problems": len(problems)})
        store.close()
    except Exception:  # noqa: BLE001  history only
        pass
    for p in problems[:20]:
        console.print(f"[yellow]{p}[/yellow]")
    if len(problems) > 20:
        console.print(f"[yellow]...and {len(problems) - 20} more[/yellow]")


@app.command("purge")
def purge_cmd(
    older_than_days: int = typer.Option(0, "--older-than-days", help="Only purge runs older than this (0 = all)"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
):
    """Permanently delete quarantined files (this frees the disk space)."""
    if not yes and not typer.confirm("Permanently delete quarantined files? Restore is impossible afterwards."):
        console.print("Aborted.")
        raise typer.Exit(0)
    runs, freed = purge(older_than_days)
    console.print(f"Purged {runs} run(s), freed {_human_size(freed)}.")


@app.command()
def stats(last: int = typer.Option(30, "--last", help="Days of audit history to summarize")):
    """Summarize disk space freed from the audit log."""
    logger = AuditLogger()
    entries = logger.read_since(last)
    if not entries:
        console.print(f"No audit entries in the last {last} days.")
        return

    by_target: dict[str, dict] = {}
    for e in entries:
        b = by_target.setdefault(e["target"], {"count": 0, "bytes": 0})
        b["count"] += 1
        b["bytes"] += e["size"]

    table = Table(title=f"yuma stats (last {last} days)")
    table.add_column("Target")
    table.add_column("Files deleted", justify="right")
    table.add_column("Freed", justify="right")

    total_bytes = 0
    for target_name, agg in sorted(by_target.items()):
        total_bytes += agg["bytes"]
        table.add_row(target_name, str(agg["count"]), _human_size(agg["bytes"]))

    console.print(table)
    console.print(f"[bold]Total freed:[/bold] {_human_size(total_bytes)}")


def main():
    if sys.platform != "win32":
        console.print("[red]yuma is Windows-only.[/red]")
        raise SystemExit(1)
    app()


if __name__ == "__main__":
    main()
