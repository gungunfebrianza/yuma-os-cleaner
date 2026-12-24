"""CLI for the smaller features: home, space, trash, downloads, projects, budget, diff, dupes, Claude Code hooks."""
import os
import shutil
import time
from datetime import datetime
from pathlib import Path

import typer
from yuma.out import LazyConsole as Console
from yuma.out import Table

from yuma import out
from yuma.receipt import hb


def _ago(ts: float) -> str:
    s = max(0.0, time.time() - ts)
    return f"{s / 60:.0f}m" if s < 3600 else f"{s / 3600:.0f}h" if s < 86400 else f"{s / 86400:.0f}d"


def _record_action(kind: str, summary: str, **kw) -> None:
    try:
        from yuma.store import Store

        with Store() as st:
            st.record_action(kind, summary, **kw)
    except Exception:  # noqa: BLE001  history only
        pass


def remove_paths(items, *, quarantine: bool, keep_days: int, target: str, idle_minutes: float = 0.0):
    """Remove (or quarantine) whole files and folders through the cleaner's checks (same file,
    no link swapped in, not open by anyone). Returns (bytes, locked, quarantine run id)."""
    from yuma.audit import AuditLogger
    from yuma.builds import Build
    from yuma.diskcli import remove_builds
    from yuma.quarantine import Quarantine, purge

    q = None
    if quarantine:
        purge(keep_days)
        q = Quarantine()
    builds = [Build(path=i.path, kind=target, bytes=i.bytes, files=1,
                    newest=getattr(i, "mtime", 0.0) if not getattr(i, "is_dir", True) else 0.0,
                    is_file=not getattr(i, "is_dir", True)) for i in items]
    with AuditLogger() as alog:
        freed, locked = remove_builds(builds, alog, idle_minutes, quarantine=q, target_name=target)
    return freed, locked, q.run_id if q else None


def run_home(console: Console) -> None:
    """The screen `yuma` shows with no command: free space, trend, and the next three things to do."""
    from yuma import home

    data = home.gather()
    if not out.machine():
        home.render(console, data)
    first = data["actions"][0] if data["actions"] else None
    out.done(" | ".join(f"{d['drive']} {hb(d['free'])} free" for d in data["drives"])
             + (f"; next: {first['command']}" + (f" (~{hb(first['gain'])})" if first["gain"] else "")
                if first else ""), **data)


def register(app: typer.Typer, console: Console) -> None:
    # --- home -----------------------------------------------------------------------------
    @app.command("home", hidden=True)
    def home_cmd():
        """The screen `yuma` shows with no command: free space, trend, and the next three things to do."""
        run_home(console)

    # --- space ----------------------------------------------------------------------------
    @app.command("space")
    def space_cmd():
        """Space the system holds on its own: purgeable space and local Time Machine snapshots (macOS),
        the Trash / Recycle Bin, system logs. Read-only: prints the command that frees each."""
        from yuma import trash
        from yuma.platforms import IS_LINUX, IS_MAC, system_volume

        lines, data = [], {}
        vol = system_volume()
        du = shutil.disk_usage(vol)
        data["free"] = du.free
        if IS_MAC:
            from yuma import macspace

            important, purg = macspace.purgeable("/")
            if important is not None:
                lines.append(f"/ free {hb(du.free)} (what df and yuma count) | available for important use "
                             f"{hb(important)} (what Finder shows): {hb(purg or 0)} purgeable")
                data.update(important=important, purgeable=purg)
            else:
                lines.append(f"/ free {hb(du.free)}")
            snaps = macspace.local_snapshots("/")
            if snaps is None:
                lines.append("local Time Machine snapshots: could not ask tmutil")
            elif snaps:
                oldest = min((s.created for s in snaps if s.created), default=None)
                lines.append(f"local Time Machine snapshots: {len(snaps)}"
                             + (f", oldest {datetime.fromtimestamp(oldest):%Y-%m-%d %H:%M}" if oldest else "")
                             + f". macOS thins them when space runs low; now: `{macspace.THIN_HINT}`")
            else:
                lines.append("local Time Machine snapshots: none")
            data["local_snapshots"] = [s.name for s in snaps or []]
        else:
            lines.append(f"{vol} free {hb(du.free)} of {hb(du.total)}")
        t = trash.info()
        if t.bytes is None:
            lines.append(f"Trash: {t.note}" + (" (`yuma trash --empty` empties it through Finder)" if IS_MAC else ""))
        else:
            lines.append(f"Trash: {hb(t.bytes)}" + (f" in {t.items:,} item(s)" if t.items is not None else "")
                         + (" (`yuma trash --empty`)" if t.bytes else ""))
        data["trash"] = {"where": t.where, "bytes": t.bytes, "items": t.items}
        if IS_LINUX:
            import subprocess

            try:
                r = subprocess.run(["journalctl", "--disk-usage"], capture_output=True, text=True, timeout=10,
                                   stdin=subprocess.DEVNULL)
                msg = r.stdout.strip().splitlines()[-1] if r.returncode == 0 and r.stdout.strip() else ""
            except (OSError, subprocess.SubprocessError, IndexError):
                msg = ""
            if msg:
                lines.append(f"system journal: {msg} (`sudo journalctl --vacuum-time=2weeks` trims it)")
                data["journal"] = msg
        from yuma import pagefile
        from yuma.diskcli import SYSTEM_NAMES

        sysf = pagefile._sys_files(SYSTEM_NAMES)
        if sysf:
            lines.append("system files: " + ", ".join(f"{p} {hb(b)}" for p, b in sysf))
            data["system_files"] = dict(sysf)
        for ln in lines:
            console.print(ln, markup=False, highlight=False)
        out.done(" | ".join(lines), **data)

    # --- trash ----------------------------------------------------------------------------
    @app.command("trash")
    def trash_cmd(
        empty: bool = typer.Option(False, "--empty", help="Empty it (the system's own way)"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    ):
        """The Trash / Recycle Bin: size, and --empty to empty it. Files there were already deleted by you."""
        from yuma import trash
        from yuma.platforms import system_volume
        from yuma.receipt import free_of, print_receipt

        if empty:
            out.require_yes(yes, "empty the Trash")
        t = trash.info()
        size = "unknown" if t.bytes is None else hb(t.bytes)
        console.print(f"{t.where}: {size}" + (f", {t.items:,} item(s)" if t.items is not None else "")
                      + (f" ({t.note})" if t.note else ""), markup=False, highlight=False)
        if not empty:
            out.done(f"trash: {size}", where=t.where, bytes=t.bytes, items=t.items)
            return
        if t.bytes == 0:
            console.print("Already empty.")
            out.done("trash: already empty", freed=0)
            return
        if not out.confirm(f"Empty the Trash ({size})? This cannot be undone.", yes):
            console.print("Aborted.")
            raise typer.Exit(0)
        vol = system_volume()
        before = free_of(vol)
        from yuma.audit import AuditLogger

        with AuditLogger() as audit:
            ok, detail, freed = trash.empty(audit)
            if ok and freed:
                audit.log_event("trash", t.items or 0, freed, action="delete")
        if not ok:
            out.fail(f"trash: {detail}")
        _record_action("trash", f"emptied the Trash ({hb(freed)})", target=t.where, bytes_freed=freed)
        print_receipt(console, volume=vol, free_before=before, free_after=free_of(vol), parts={"trash": freed})
        out.done(f"trash: emptied, freed {hb(freed)} ({detail})", freed=freed, detail=detail)

    # --- downloads ------------------------------------------------------------------------
    @app.command("downloads")
    def downloads_cmd(
        min_age_days: float = typer.Option(30, "--min-age-days", help="Only files not changed for this long"),
        kind: str = typer.Option("installer,image", "--kind", help="installer, image, archive (comma-separated)"),
        installed_only: bool = typer.Option(False, "--installed-only",
                                            help="Only installers whose app is already installed"),
        folder: Path = typer.Option(None, "--folder", help="Another folder instead of Downloads"),
        top: int = typer.Option(25, "--top", help="Rows listed (0 = all)"),
        execute: bool = typer.Option(False, "--execute", help="Remove them (default is the list)"),
        delete: bool = typer.Option(False, "--delete", help="With --execute: delete instead of quarantining"),
        keep_days: int = typer.Option(14, "--keep-days", help="Quarantine retention"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    ):
        """Old installers and disk images in Downloads, marking the ones whose app is already installed.

        --execute moves them to the quarantine (undo with `yuma restore`); --delete deletes them."""
        from yuma import downloads as dl
        from yuma.live import processes, users_many
        from yuma.platforms import volume_of
        from yuma.receipt import free_of, print_receipt

        kinds = tuple(k.strip() for k in kind.split(",") if k.strip())
        bad = [k for k in kinds if k not in dl.KINDS]
        if bad:
            out.fail(f"--kind: unknown {', '.join(bad)}; choose from {', '.join(dl.KINDS)}")
        if execute:
            out.require_yes(yes, "remove downloads")
        where = str(folder) if folder else dl.downloads_dir()
        with console.status(f"Looking through {where}..."):
            found = dl.scan(where, min_age_days=min_age_days, kinds=kinds)
            if installed_only:
                found = [d for d in found if d.installed]
            for d, users in zip(found, users_many([(d.path, d.newest_files) for d in found], processes())):
                d.users = users
        t = Table(title=f"{where}: {', '.join(kinds)} older than {min_age_days:g} days")
        for col, just in (("File", "left"), ("Kind", "left"), ("Size", "right"), ("Changed", "right"),
                          ("Installed", "left")):
            t.add_column(col, justify=just, overflow="fold")
        for d in found[:top or None]:
            t.add_row(d.name, d.kind, hb(d.bytes), _ago(d.mtime) + " ago",
                      d.installed or ("in use: " + ", ".join(d.users[:2]) if d.users else ""))
        if found:
            console.print(t)
        todo = [d for d in found if not d.users]
        total = sum(d.bytes for d in todo)
        inst = [d for d in todo if d.installed]
        summary = (f"downloads: {len(todo)} file(s) {hb(total)}"
                   + (f", {len(inst)} already installed ({hb(sum(d.bytes for d in inst))})" if inst else ""))
        console.print(summary)
        data = {"folder": where, "bytes": total, "items": [
            {"path": d.path, "kind": d.kind, "bytes": d.bytes, "mtime": int(d.mtime), "installed": d.installed,
             "users": d.users} for d in found]}
        if not todo or not execute:
            if todo:
                console.print("[dim]List only. --execute moves them to the quarantine (undo-able); "
                              "--installed-only narrows to installers whose app is installed.[/dim]")
            out.done(summary, **data)
            return
        verb = "Permanently delete" if delete else "Move to quarantine"
        if not out.confirm(f"{verb} {len(todo)} download(s) ({hb(total)})?", yes):
            console.print("Aborted.")
            raise typer.Exit(0)
        vol = volume_of(where)
        before = free_of(vol)
        freed, locked, run = remove_paths(todo, quarantine=not delete, keep_days=keep_days, target="downloads",
                                          idle_minutes=min_age_days * 1440)
        if run and freed:
            _record_action("quarantine", f"downloads quarantined {hb(freed)}", target=run, reversible=True,
                           undo_data={"run_id": run}, bytes_quarantined=freed)
        elif freed:
            _record_action("downloads", f"downloads deleted {hb(freed)}", target=where, bytes_freed=freed)
        print_receipt(console, volume=vol, free_before=before, free_after=free_of(vol), parts={"downloads": freed},
                      quarantined=run is not None, stayed=[f"{locked} in use or changed"] if locked else None,
                      undo=f"yuma restore {run}" if run else None, keep_days=keep_days)
        out.done(f"downloads: {'quarantined' if run else 'deleted'} {hb(freed)}"
                 + (f"; undo: yuma restore {run}" if run else ""), freed=freed, locked=locked, quarantine_run=run,
                 **data)

    # --- projects -------------------------------------------------------------------------
    @app.command("projects")
    def projects_cmd(
        path: list[Path] = typer.Option(None, "--path", help="Folder with your projects; repeatable "
                                                              "(default: ~/code, ~/projects, ~/src, ~/dev... that exist)"),
        idle_days: float = typer.Option(60, "--idle-days", help="Projects untouched for this long"),
        min_mb: float = typer.Option(50, "--min-mb", help="Hide smaller folders"),
        kind: str = typer.Option("node_modules,venv", "--kind", help="node_modules, venv"),
        top: int = typer.Option(20, "--top", help="Rows listed (0 = all)"),
        execute: bool = typer.Option(False, "--execute", help="Remove them (default is the list)"),
        quarantine: bool = typer.Option(False, "--quarantine", help="Move to quarantine instead of deleting"),
        keep_days: int = typer.Option(14, "--keep-days", help="With --quarantine: purge older quarantine runs"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    ):
        """node_modules and virtualenvs of projects nobody touched for --idle-days, ranked by size x days idle.

        A reinstall brings them back (npm install, pip install -r requirements.txt)."""
        from yuma import projects as pj
        from yuma.live import processes
        from yuma.platforms import volume_of
        from yuma.receipt import free_of, print_receipt

        kinds = {k.strip() for k in kind.split(",") if k.strip()}
        if kinds - {"node_modules", "venv"}:
            out.fail("--kind: choose node_modules, venv")
        if execute:
            out.require_yes(yes, "remove dependency folders")
        roots = [str(p) for p in path] if path else pj.default_roots()
        if not roots:
            out.fail("No project folder found; pass --path (e.g. --path ~/code)")
        with console.status("Looking for node_modules and virtualenvs..."):
            found = [d for d in pj.find(roots) if d.kind in kinds and d.bytes >= min_mb * 1024**2]
            ok, kept = pj.split(found, idle_days, processes())
        ranked = sorted(found, key=lambda d: -d.score)
        ok_ids = {d.path for d in ok}
        t = Table(title=f"Dependency folders (removable: project untouched for {idle_days:g}+ days, not in use)")
        for col, just in (("Project", "left"), ("Folder", "left"), ("Size", "right"), ("Idle", "right"),
                          ("State", "left")):
            t.add_column(col, justify=just, overflow="fold")
        for d in ranked[:top or None]:
            state = "removable" if d.path in ok_ids else ("in use: " + ", ".join(d.users[:2]) if d.users else "recent")
            t.add_row(d.project, os.path.basename(d.path), hb(d.bytes), f"{d.idle_days:.0f}d", state)
        if found:
            console.print(t)
        total = sum(d.bytes for d in ok)
        summary = f"projects: {len(ok)} removable {hb(total)} of {len(found)} dependency folder(s) under {', '.join(roots)}"
        console.print(summary)
        data = {"roots": roots, "bytes": total, "items": [
            {"path": d.path, "project": d.project, "kind": d.kind, "bytes": d.bytes, "idle_days": round(d.idle_days, 1),
             "state": "removable" if d.path in ok_ids else ("in use" if d.users else "recent"), "users": d.users}
            for d in ranked]}
        if not ok or not execute:
            if ok:
                console.print("[dim]List only. --execute removes them (--quarantine to keep a way back); each comes "
                              "back with its reinstall: " + "; ".join(sorted({d.reinstall for d in ok})) + "[/dim]")
            out.done(summary, **data)
            return
        verb = "Move to quarantine" if quarantine else "Permanently delete"
        if not out.confirm(f"{verb} {len(ok)} dependency folder(s) ({hb(total)})? Reinstall brings them back.", yes):
            console.print("Aborted.")
            raise typer.Exit(0)
        vol = volume_of(ok[0].path)
        before = free_of(vol)
        freed, locked, run = remove_paths(ok, quarantine=quarantine, keep_days=keep_days, target="projects",
                                          idle_minutes=idle_days * 1440)
        if run and freed:
            _record_action("quarantine", f"projects quarantined {hb(freed)}", target=run, reversible=True,
                           undo_data={"run_id": run}, bytes_quarantined=freed)
        elif freed:
            _record_action("projects", f"projects removed {hb(freed)} of dependencies", target="projects",
                           bytes_freed=freed)
        print_receipt(console, volume=vol, free_before=before, free_after=free_of(vol), parts={"projects": freed},
                      quarantined=run is not None, stayed=[f"{locked} file(s) in use or changed"] if locked else None,
                      undo=f"yuma restore {run}" if run else None, keep_days=keep_days)
        out.done(f"projects: {'quarantined' if run else 'freed'} {hb(freed)}", freed=freed, locked=locked,
                 quarantine_run=run, **data)

    # --- budget ---------------------------------------------------------------------------
    @app.command("budget")
    def budget_cmd(
        action: str = typer.Argument("list", help="list | add | remove | check"),
        path: Path = typer.Argument(None, help="Folder (add, remove)"),
        size: str = typer.Argument(None, help="Limit for add, e.g. 5G or 500M"),
    ):
        """Space budgets per folder: `yuma budget add ~/Library/Caches/foo 5G`. `yuma watch` alerts when one
        is over and names what grew; `check` measures now."""
        from yuma import budgets as bg

        if action == "add":
            if path is None or size is None:
                out.fail("usage: yuma budget add <folder> <size>, e.g. yuma budget add ~/Library/Caches/foo 5G")
            try:
                limit = bg.parse_bytes(size)
            except ValueError as e:
                out.fail(str(e))
            if not os.path.exists(os.path.expanduser(str(path))):
                out.fail(f"No such folder: {path}")
            b = bg.add(str(path), limit)
            console.print(f"Budget: {b.path} may use {hb(limit)}. `yuma watch` checks it every full tick.")
            out.done(f"budget: {b.path} {hb(limit)}", path=b.path, limit=limit)
            return
        if action == "remove":
            if path is None:
                out.fail("usage: yuma budget remove <folder>")
            ok = bg.remove(str(path))
            console.print("Removed." if ok else "No budget for that folder.")
            out.done("budget: removed" if ok else "budget: none for that folder", removed=ok)
            return
        if action not in ("list", "check"):
            out.fail("action must be list, add, remove or check")
        items = bg.load()
        if not items:
            console.print("No budgets. Add one: yuma budget add <folder> <size>")
            out.done("budget: none", budgets=[])
            return
        checks = bg.check(items) if action == "check" else None
        t = Table(title="Space budgets")
        for col, just in (("Folder", "left"), ("Limit", "right"), ("Now", "right"), ("", "left")):
            t.add_column(col, justify=just, overflow="fold")
        rows = []
        for i, b in enumerate(items):
            c = next((c for c in checks or [] if c.budget is b), None)
            now_b = c.bytes if c else b.last_bytes
            state = ("[red]over[/red]" if c and c.over else "ok") if c else (
                f"measured {_ago(b.last_ts)} ago" if b.last_ts else "not measured yet")
            if c and c.grew:
                state += " · grew: " + ", ".join(f"{p} +{hb(g)}" for p, g in c.grew[:2])
            t.add_row(b.path, hb(b.limit), hb(now_b) if now_b is not None else "-", state)
            rows.append({"path": b.path, "limit": b.limit, "bytes": now_b, "over": bool(c and c.over)})
        console.print(t)
        over = [r for r in rows if r["over"]]
        out.done(f"budget: {len(rows)} folder(s)" + (f", {len(over)} over" if over else ""), budgets=rows)

    # --- diff -----------------------------------------------------------------------------
    @app.command("diff")
    def diff_cmd(
        since: str = typer.Option("24h", "--since", help="Compare with the snapshot this long ago: 6h, 24h, 7d"),
        top: int = typer.Option(10, "--top", help="Families per list"),
    ):
        """What changed in temp since then: new families, the fastest growers, what got cleaned.
        Built from `yuma watch` snapshots (or `yuma snapshot` run now and then)."""
        from yuma.store import Store

        unit = since[-1:].lower()
        try:
            span = float(since[:-1]) * {"h": 3600, "d": 86400, "m": 60}[unit]
        except (KeyError, ValueError):
            out.fail("--since: a number and a unit, e.g. 6h, 24h, 7d")
        now = time.time()
        with Store() as st:
            snaps = st.snapshots(since=now - span - 86400, full_only=True)
        if len(snaps) < 2:
            console.print("Not enough history: `yuma diff` compares full snapshots. Run `yuma snapshot` now and "
                          "later, or let `yuma watch --install` take them.")
            out.done("diff: not enough snapshots", families=[])
            return
        new = snaps[-1]
        old = min(snaps[:-1], key=lambda s: abs((now - span) - s.ts))
        names = set(old.families) | set(new.families)
        rows = []
        for n in names:
            a, b = old.families.get(n), new.families.get(n)
            rows.append((n, a.bytes if a else 0, b.bytes if b else 0, a is None, b is None))
        grown = sorted((r for r in rows if r[2] > r[1] and not r[3]), key=lambda r: r[1] - r[2])[:top]
        appeared = sorted((r for r in rows if r[3] and r[2]), key=lambda r: -r[2])[:top]
        shrunk = sorted((r for r in rows if r[2] < r[1]), key=lambda r: r[2] - r[1])[:top]
        head = (f"temp {hb(old.total_bytes)} -> {hb(new.total_bytes)} "
                f"({'+' if new.total_bytes >= old.total_bytes else '-'}{hb(abs(new.total_bytes - old.total_bytes))}) "
                f"between {datetime.fromtimestamp(old.ts):%m-%d %H:%M} and {datetime.fromtimestamp(new.ts):%m-%d %H:%M}; "
                f"free {hb(old.free_bytes)} -> {hb(new.free_bytes)}")
        console.print(head, markup=False, highlight=False)
        for title, items, sign in (("New families", appeared, "+"), ("Grew", grown, "+"),
                                   ("Shrank or cleaned", shrunk, "-")):
            if not items:
                continue
            t = Table(title=title)
            for col, just in (("Family", "left"), ("Before", "right"), ("Now", "right"), ("Change", "right")):
                t.add_column(col, justify=just, overflow="fold")
            for n, a, b, _x, _y in items:
                t.add_row(n, hb(a), hb(b), f"{sign}{hb(abs(b - a))}")
            console.print(t)
        out.done(head, before_ts=old.ts, after_ts=new.ts, before_bytes=old.total_bytes, after_bytes=new.total_bytes,
                 new=[[n, b] for n, _a, b, _x, _y in appeared], grew=[[n, b - a] for n, a, b, _x, _y in grown],
                 shrank=[[n, a - b] for n, a, b, _x, _y in shrunk])

    # --- dupes ----------------------------------------------------------------------------
    @app.command("dupes")
    def dupes_cmd(
        path: list[Path] = typer.Option(..., "--path", help="Folder to search; repeatable"),
        min_mb: float = typer.Option(50, "--min-mb", help="Only files at least this big"),
        top: int = typer.Option(20, "--top", help="Groups listed (0 = all)"),
    ):
        """Identical big files (hard links and APFS clones are not counted as copies). Report only: nothing changes."""
        from yuma import dupes
        from yuma.platforms import IS_MAC

        roots = [os.path.abspath(os.path.expanduser(str(p))) for p in path]
        with console.status("Comparing files (size, then the first and last 64 KB, then everything)...") as s:
            groups = dupes.find(roots, int(min_mb * 1024**2),
                                progress=lambda p: s.update(f"Comparing {os.path.basename(p)}..."))
        wasted = sum(g.wasted for g in groups)
        for g in groups[:top or None]:
            console.print(f"[bold]{hb(g.size)}[/bold] x {len(g.paths)}" + (f" ({g.clones} already a clone)" if g.clones
                                                                            else "") + f": {hb(g.wasted)} in copies")
            for p in g.paths:
                console.print(f"  {p}", markup=False, highlight=False)
        summary = f"dupes: {len(groups)} group(s) of identical files, {hb(wasted)} in extra copies"
        console.print(summary)
        if groups and IS_MAC:
            console.print("[dim]On APFS, `cp -c original copy` turns a copy into a clone: the space comes back and "
                          "both stay separate files (a change to one does not touch the other).[/dim]")
        out.done(summary, wasted=wasted, groups=[{"size": g.size, "paths": g.paths, "clones": g.clones,
                                                  "wasted": g.wasted} for g in groups])

    # --- app launcher ---------------------------------------------------------------------
    app_cmds = typer.Typer(help="yuma as an app with an icon in Spotlight / the Start menu / the app launcher")
    app.add_typer(app_cmds, name="app")

    @app_cmds.callback(invoke_without_command=True)
    def app_status(ctx: typer.Context):
        """Is the launcher installed, and where."""
        if ctx.invoked_subcommand is not None:
            return
        from yuma import launcher

        paths = [p for p in launcher.installed_paths() if p.exists()]
        if paths:
            console.print("Installed: " + ", ".join(str(p) for p in paths), markup=False, highlight=False)
        else:
            console.print("Not installed. `yuma app install` adds Yuma to your system's app search.")
        out.done("app: " + ("installed" if paths else "not installed"), installed=[str(p) for p in paths])

    @app_cmds.command("install")
    def app_install(
        allow_changes: bool = typer.Option(False, "--allow-changes",
                                           help="The dashboard it opens may close apps and toggle startup entries"),
        desktop: bool = typer.Option(False, "--desktop", help="Windows: also put a shortcut on the desktop"),
    ):
        """Add Yuma (with its icon) where app search finds it: ~/Applications on macOS, the Start menu on
        Windows, ~/.local/share/applications on Linux. Opening it shows the dashboard."""
        from yuma import launcher

        try:
            done = launcher.install(allow_changes=allow_changes, desktop=desktop)
        except OSError as e:
            out.fail(f"app install: {e}")
        for d in done:
            console.print(f"[green]added[/green] {d}", highlight=False)
        console.print("[dim]Search for \"Yuma\" to open the dashboard; `yuma app uninstall` removes it. It runs "
                      f"{launcher.python_exe()}: reinstall if you move or recreate that environment.[/dim]")
        _record_action("app", "installed the app launcher", target="; ".join(done))
        out.done("app: installed " + "; ".join(done), installed=done)

    @app_cmds.command("uninstall")
    def app_uninstall():
        """Remove what `yuma app install` added."""
        from yuma import launcher

        removed = launcher.uninstall()
        for r in removed:
            console.print(f"removed {r}", markup=False, highlight=False)
        if not removed:
            console.print("Nothing to remove.")
        out.done(f"app: removed {len(removed)} item(s)", removed=removed)

    @app_cmds.command("open")
    def app_open(
        allow_changes: bool = typer.Option(False, "--allow-changes", help="Start the dashboard with changes allowed"),
        no_browser: bool = typer.Option(False, "--no-browser", help="Only make sure the dashboard runs; print its URL"),
    ):
        """What the app icon runs: the dashboard in the browser, started in the background when it is not
        running (it stops itself 30 minutes after the last page closes)."""
        from yuma import launcher

        try:
            url = launcher.open_dashboard(allow_changes=allow_changes, browser=not no_browser)
        except OSError as e:
            try:
                from yuma.notify import toast

                toast("yuma: could not open the dashboard", str(e))
            except Exception:  # noqa: BLE001
                pass
            out.fail(str(e))
        console.print(url, markup=False, highlight=False)
        out.done(f"app: dashboard at {url}", url=url)

    # --- Claude Code hooks ----------------------------------------------------------------
    hooks_app = typer.Typer(help="Integrations: `yuma hooks claude` tidies Claude Code session scratch when a "
                                 "session ends")
    app.add_typer(hooks_app, name="hooks")

    @hooks_app.command("claude")
    def hooks_claude(
        install: bool = typer.Option(False, "--install", help="Add the SessionEnd hook to ~/.claude/settings.json"),
        uninstall: bool = typer.Option(False, "--uninstall", help="Remove what --install added"),
        statusline: bool = typer.Option(False, "--statusline", help="With --install: also set the status line "
                                                                    "(only when none is set)"),
        mode: str = typer.Option("quarantine", "--mode", help="quarantine (undo-able) | delete"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    ):
        """Claude Code: when a session ends, move its scratch to the quarantine (a session in use stays)."""
        from yuma import claudehooks as ch

        st = ch.state()
        if not install and not uninstall:
            console.print(f"{st['path']}: SessionEnd hook {'installed' if st['hook'] else 'not installed'}, "
                          f"status line {st['statusline'] or 'not set'}", markup=False, highlight=False)
            console.print("[dim]`yuma hooks claude --install [--statusline]` adds them; this is what goes in:[/dim]")
            console.print(f'  hooks.SessionEnd: {ch.hook_command(mode)}', markup=False, highlight=False)
            console.print(f'  statusLine:       {ch.status_command()}', markup=False, highlight=False)
            out.done(f"hooks claude: hook {'on' if st['hook'] else 'off'}, statusline {st['statusline'] or 'none'}",
                     **st)
            return
        out.require_yes(yes, "change ~/.claude/settings.json")
        if not out.confirm(f"{'Remove yuma from' if uninstall else 'Add yuma to'} {st['path']}? "
                           f"(the current file is kept as settings.json.yuma.bak)", yes):
            raise typer.Exit(0)
        try:
            changed = ch.uninstall() if uninstall else ch.install(mode=mode, statusline=statusline)
        except (ValueError, OSError) as e:
            out.fail(str(e))
        for c in changed or ["nothing to change"]:
            console.print(c, markup=False, highlight=False)
        if install:
            console.print("[dim]New Claude Code sessions pick it up; `yuma history` lists what the hook did, "
                          "`yuma restore` brings a session back.[/dim]")
        out.done("hooks claude: " + "; ".join(changed or ["nothing to change"]), changed=changed)

    @app.command("hook", hidden=True)
    def hook_cmd(
        event: str = typer.Argument(..., help="session-end"),
        mode: str = typer.Option("quarantine", "--mode"),
    ):
        """Called by Claude Code (see `yuma hooks claude`). Reads the hook's JSON on stdin."""
        import json
        import sys

        from yuma import claudehooks as ch

        if event != "session-end" or mode not in ch.MODES:
            print(json.dumps({"ok": False, "error": "usage: yuma hook session-end [--mode quarantine|delete]"}))
            raise typer.Exit(0)  # never fail Claude Code's exit
        try:
            res = ch.session_end(ch.read_payload(sys.stdin), mode=mode)
        except Exception as e:  # noqa: BLE001
            res = {"ok": False, "error": str(e)}
        print(json.dumps(res), file=sys.stderr)

    @app.command("statusline", hidden=True)
    def statusline_cmd():
        """One line about free space (what `python -m yuma.statusline` prints)."""
        from yuma import statusline

        statusline.main()
