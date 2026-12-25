"""CLI for disk space beyond the temp clean: status, rescue, stale, builds, recent, relocate, pagefile."""
import glob
import os
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import typer
from yuma.out import LazyConsole as Console
from yuma.out import Table

from yuma import builds as bld
from yuma import complete
from yuma import devcache, out, pagefile, recent as rec, relocate as rel, scratch, stale as stl
from yuma.audit import AuditLogger
from yuma.cleaner import CleanPlan, CleanResult, clean_target, tree_stats
from yuma.live import processes
from yuma.paths import check_sandbox, expand_path, temp_roots
from yuma.platforms import IS_WINDOWS, io_threads, require, system_volume, volume_label, volume_of, volumes
from yuma.quarantine import Quarantine, purge
from yuma.runlog import record_clean
from yuma.store import Store
from yuma.targets import TARGET_REGISTRY, Target

SYSTEM_NAMES = ("pagefile.sys", "hiberfil.sys", "swapfile.sys")


def _hb(n: float) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def _ago(ts: float) -> str:
    s = max(0.0, time.time() - ts)
    return f"{s / 60:.0f}m" if s < 3600 else f"{s / 3600:.0f}h" if s < 86400 else f"{s / 86400:.0f}d"


def _excludes(cli: list[str] | None) -> list[str]:
    from yuma.cli import _load_excludes

    return _load_excludes(cli)


def _record(result: CleanResult, dry_run: bool = False, q: Quarantine | None = None) -> None:
    try:
        with Store() as store:
            record_clean(store, result, workers=io_threads(8), source="clean", dry_run=dry_run,
                         quarantine_run=q.run_id if q else None)
    except Exception:  # noqa: BLE001  history only
        pass


def _norm_drive(d: str) -> str:
    """--drive value to a volume root: D: or d -> D:\\ on Windows; a mount path on macOS."""
    if not IS_WINDOWS:
        return os.path.realpath(d.strip() or "/")
    d = d.strip().rstrip("\\/").rstrip(":")
    return f"{d.upper()}:\\"


def _sys_file_hint(path: str) -> str:
    if not IS_WINDOWS:
        return "managed by macOS (swap / sleep image), not something to delete"
    return f"see `yuma {'hibernate' if 'hiber' in path.lower() else 'pagefile'}`"


STEP_SAFETY = {
    "stale": "whole top-level temp folders with nothing written for --idle-hours; right before removing, "
             "each is asked again whether a process has its newest files open, works inside it or names it on "
             "its command line, and each file must still be the one listed (device, inode, ctime) and old enough",
    "temp": "single temp files older than --min-age-days; at removal each must still be the same file in the "
            "same folder (no link swapped in), still old enough, and not open or mapped by any process",
    "scratch": "whole Claude Code sessions: nothing written to the session or its transcript for --idle-hours "
               "and no process using it; folders that are not sessions are never touched",
    "builds": "folders their tools rebuild (CACHEDIR.TAG, .next, __pycache__...) and big task outputs, untouched "
              "for 30 min and not in use",
    "caches": "cleared by each package manager's own command, never by deleting files; packages download again "
              "when a project next needs them",
    "trash": "only with --trash: the Trash / Recycle Bin, emptied the system's own way; files there were already "
             "deleted by you, and this step cannot be undone (not even with --quarantine)",
}


def _folder_cache(fresh: bool = False):
    """A FolderCache for a read-only measurement, or None when off (--fresh, YUMA_FOLDER_CACHE=0)."""
    from yuma import foldercache

    if fresh or not foldercache.enabled():
        return None
    return foldercache.FolderCache()


def _save_cache(cache) -> None:
    if cache is not None:
        cache.save()


def remove_builds(items: list[bld.Build], audit: AuditLogger, idle_minutes: float,
                  *, quarantine: Quarantine | None = None, target_name: str = "builds") -> tuple[int, int]:
    """Remove (or quarantine) rebuildable folders and task outputs. (bytes freed/quarantined, files locked).
    Re-checks each file before removing it: old enough, not open, and, when the listing gave its
    mtime (b.newest), still the version listed (a file replaced or rewritten since stays)."""
    from yuma.owners import shared_index

    # one process scan serves the whole batch (a scan per item cost a second each on macOS)
    with shared_index(sorted({os.path.dirname(b.path) for b in items})):
        return _remove_builds(items, audit, idle_minutes, quarantine, target_name)


def _remove_builds(items, audit, idle_minutes, quarantine, target_name) -> tuple[int, int]:
    from yuma.cleaner import _remove_one, is_reparse_point
    from yuma.owners import clean_in_use_index, dir_prefixes
    import stat as statmod

    freed = locked = 0
    cutoff = time.time() - idle_minutes * 60
    for b in items:
        if b.is_file:
            check_sandbox(b.path)
            try:
                st = os.lstat(b.path)
                if is_reparse_point(st) or not statmod.S_ISREG(st.st_mode):
                    locked += 1
                    continue
                if b.newest and st.st_mtime != b.newest:
                    locked += 1  # rewritten or replaced since it was listed: not the file that was shown
                    continue
                parent = os.path.dirname(b.path)
                pst = os.lstat(parent)
                parent_id = (pst.st_dev, pst.st_ino) if pst.st_ino else None
                in_use = clean_in_use_index(dir_prefixes([parent]))
                item = (b.path, b.bytes, not (st.st_mode & statmod.S_IWRITE), st.st_dev, st.st_ino,
                        parent_id, st.st_ctime_ns, st.st_mtime_ns, st.st_size)
                status, _p, sz, _d = _remove_one(item, quarantine, target_name, cutoff=cutoff, in_use=in_use)
                if status == "ok":
                    freed += sz
                    audit.log_delete(target_name, b.path, sz, quarantined=(quarantine is not None))
                elif status == "locked":
                    locked += 1
            except FileNotFoundError:
                pass
            except OSError:
                locked += 1
            continue
        res = clean_target(Target(target_name, [b.path], b.kind, literal=True, default_excludes=False),
                           min_age_days=idle_minutes / 1440, dry_run=False, audit_logger=audit,
                           quarantine=quarantine)
        freed += res.bytes_freed
        locked += res.skipped_locked
        _record(res, q=quarantine)
        try:
            st = os.lstat(b.path)
            if statmod.S_ISDIR(st.st_mode) and not is_reparse_point(st):
                os.rmdir(b.path)
        except OSError:
            pass
    audit.flush()
    return freed, locked


_COMMANDS: dict = {}  # the registered command functions, for callers inside yuma (ensure_free)


def ensure_free(volume: str, need: int, console: Console) -> int:
    """Free space on volume until it has `need` bytes free, with `yuma rescue --goal` (permanent
    delete: a quarantine would not give the space back). Returns the free bytes afterwards."""
    have = shutil.disk_usage(volume).free
    if have >= need:
        return have
    roots = temp_roots()
    if roots and volume_of(roots[0]) != volume:
        console.print(f"[yellow]{volume_label(volume)} is short of space, but temp is on {volume_label(volume_of(roots[0]))}: "
                      f"a rescue would not help this drive.[/yellow]")
        return have
    gap = need - have
    console.print(f"{volume_label(volume)}: {_hb(have)} free, under {_hb(need)}. Freeing {_hb(gap)} with "
                  f"`yuma rescue --goal`...")
    try:
        _COMMANDS["rescue"](idle_hours=6.0, min_age_days=1.0, skip="", exclude=None,
                            goal_gb=gap * 1.1 / 1024**3, quarantine=False, keep_days=14, execute=True, yes=True,
                            plan_id=None, interactive=False, explain=False, include_trash=False)
    except typer.Exit:
        pass
    return shutil.disk_usage(volume).free


def register(app: typer.Typer, console: Console) -> None:
    def gather_scratch(procs, idle_hours: float):
        root = scratch.scratch_root()
        if root is None:
            return [], [], []
        sessions = scratch.find_sessions(root)
        scratch.mark_live(sessions, procs)
        idle, active = scratch.split(sessions, 0, min_idle_hours=idle_hours)
        return sessions, idle, active

    # --- status ---------------------------------------------------------------------------
    @app.command()
    def status(
        idle_hours: float = typer.Option(6, "--idle-hours", help="What counts as idle for temp folders and sessions"),
        fresh: bool = typer.Option(False, "--fresh", help="Measure every temp folder again (no folder-size cache)"),
    ):
        """One line per area: free space and trend, temp, Claude Code scratch, caches, system files. Read-only."""
        roots = temp_roots()
        fcache = _folder_cache(fresh)
        with console.status("Measuring temp, Claude Code sessions and caches...") as st:
            from yuma.inventory import ProcessSnapshot
            psnap = ProcessSnapshot.capture()
            procs = psnap.live_procs()
            with ThreadPoolExecutor(max_workers=min(3, io_threads(3))) as pool:
                f_folders = pool.submit(stl.find_folders, roots, _excludes(None), cache=fcache)
                f_scratch = pool.submit(gather_scratch, procs, idle_hours)
                f_caches = pool.submit(devcache.survey, list(devcache.CACHES.values()) + list(devcache.ML_STORES.values())
                                       + list(devcache.DEV_STORES.values()),
                                       devcache.SIZE_TTL_S)
                folders, (sessions, idle, _), caches = f_folders.result(), f_scratch.result(), f_caches.result()
            _save_cache(fcache)
            st.update("Checking open files in temp...")
            stale_f, busy_f = stl.split(folders, idle_hours, procs)
            loose = 0
            for root in roots:
                try:
                    with os.scandir(root) as it:
                        loose += sum(e.stat(follow_symlinks=False).st_size for e in it
                                     if e.is_file(follow_symlinks=False))
                except OSError:
                    pass

        from yuma import trend as trd

        lines, data = [], {}
        temp_vol = volume_of(roots[0]) if roots else ""
        disks = []
        try:
            hist_store = Store()
        except Exception:  # noqa: BLE001  history only
            hist_store = None
        ascii_only = not trd.can_draw_blocks(console)
        from yuma.platforms import same_space

        seen_space: list[tuple[int, int]] = []
        for v in sorted(volumes(), key=lambda v: v != temp_vol):
            try:
                du = shutil.disk_usage(v)
            except OSError:
                continue
            d = volume_label(v)
            if v != temp_vol and not IS_WINDOWS and any(same_space((du.total, du.free), s) for s in seen_space):
                continue  # an APFS volume sharing its container's free space with one already listed
            seen_space.append((du.total, du.free))
            t, fc = "", None
            if hist_store is not None:
                try:
                    trd.record(hist_store, v, du.free, du.total)
                    t, fc = trd.summary(trd.history(hist_store, v, temp_volume=temp_vol), ascii_only=ascii_only)
                except Exception:  # noqa: BLE001  history only
                    t, fc = "", None
            disks.append(f"{d} {_hb(du.free)} free of {_hb(du.total)}" + (f" {t}" if t else ""))
            data.setdefault("drives", []).append({"drive": d, "free": du.free, "total": du.total,
                                                  "per_day": int(fc.bytes_per_day) if fc else None,
                                                  "days_to_full": round(fc.days_to_full, 1)
                                                  if fc and fc.days_to_full is not None else None})
        lines.append(" | ".join(disks))

        temp_total = sum(f.bytes for f in folders) + loose
        stale_b = sum(f.bytes for f in stale_f)
        in_use = [f for f in busy_f if f.users]
        unreadable_f = [f for f in busy_f if f.unreadable]
        readable_busy = [f for f in busy_f if not f.unreadable]
        lines.append(f"temp {_hb(temp_total)}: {_hb(stale_b)} in {len(stale_f)} folder(s) idle {idle_hours:g}h+"
                     + (f", {len(in_use)} folder(s) in use" if in_use else "")
                     + (f", {len(unreadable_f):,} unreadable (access denied; run elevated)" if unreadable_f else "")
                     + (f"; biggest {max(readable_busy, key=lambda f: f.bytes).name} "
                        f"{_hb(max(f.bytes for f in readable_busy))} (recent)" if readable_busy else ""))
        data["temp"] = {"bytes": temp_total, "stale_bytes": stale_b, "stale_folders": len(stale_f),
                        "unreadable_folders": len(unreadable_f),
                        "cached_folders": fcache.hits if fcache else 0,
                        "busy": [[f.name, f.bytes, int(f.newest), f.users] for f in
                                 sorted(readable_busy, key=lambda f: -f.bytes)[:5]]}

        live = [s for s in sessions if s.live]
        idle_b = sum(s.bytes for s in idle)
        lines.append(f"scratch {_hb(sum(s.bytes for s in sessions))} in {len(sessions)} session(s): "
                     f"{len(live)} in use {_hb(sum(s.bytes for s in live))}, "
                     f"{len(idle)} idle {idle_hours:g}h+ {_hb(idle_b)}")
        data["scratch"] = {"bytes": sum(s.bytes for s in sessions), "idle_bytes": idle_b, "sessions": len(sessions),
                           "live": [[s.id[:8], s.project, s.bytes, s.users[:2]] for s in live]}

        clearable = [c for c in caches if c.clearable]
        cache_b = sum(c.bytes for c in clearable)
        lines.append(f"caches {_hb(cache_b)}"
                     + (" (" + ", ".join(f"{c.cache.name} {_hb(c.bytes)}" for c in
                                         sorted(clearable, key=lambda c: -c.bytes)) + ")" if clearable else ""))
        data["caches"] = {c.cache.name: c.bytes for c in clearable}
        dev_stores = sorted((c for c in caches if c.cache.name in devcache.DEV_STORES and c.bytes),
                            key=lambda c: -c.bytes)
        caches = [c for c in caches if c.cache.name not in devcache.DEV_STORES]
        models = sorted((c for c in caches if c.cache.report_only and c.bytes), key=lambda c: -c.bytes)
        if models:
            lines.append(f"models {_hb(sum(c.bytes for c in models))} ("
                         + ", ".join(f"{c.cache.name} {_hb(c.bytes)}" for c in models) + "), not cleared by yuma")
            data["models"] = {c.cache.name: c.bytes for c in models}
        if dev_stores:
            lines.append(f"dev stores {_hb(sum(c.bytes for c in dev_stores))} ("
                         + ", ".join(f"{c.cache.name} {_hb(c.bytes)}" for c in dev_stores)
                         + "), not cleared by yuma (`yuma caches` says how)")
            data["dev_stores"] = {c.cache.name: c.bytes for c in dev_stores}
        kernels = []
        for name in ("cuda_cache", "triton_cache"):
            t = TARGET_REGISTRY.get(name)
            if t is None:
                continue
            size = sum(tree_stats(p)[0] for pat in t.paths for p in glob.glob(expand_path(pat)) if os.path.isdir(p))
            if size:
                kernels.append((name, size))
        if kernels:
            lines.append("gpu kernel caches " + ", ".join(f"{n} {_hb(b)}" for n, b in kernels)
                         + " (rebuilt on demand: `yuma clean --target " + ",".join(n for n, _ in kernels) + "`)")
            data["gpu_kernel_caches"] = dict(kernels)

        sysf = pagefile._sys_files(SYSTEM_NAMES)
        if sysf:
            lines.append("system files: " + ", ".join(f"{p} {_hb(b)}" for p, b in sysf))
        data["system_files"] = dict(sysf)

        from yuma.quarantine import quarantine_health
        qh = quarantine_health(14)
        if qh["bytes"]:
            lines.append(f"quarantine {_hb(qh['bytes'])} in {len(qh['runs'])} run(s) (`yuma purge` frees it)")
        data["quarantine_bytes"] = qh["bytes"]

        can_free = stale_b + idle_b + cache_b + qh["bytes"]
        lines.append(f"free now: about {_hb(can_free)} with `yuma rescue`" if can_free >= 100 * 1024**2
                     else "nothing big to free right now")
        data["rescue_bytes"] = can_free
        for ln in lines:
            console.print(ln, markup=False, highlight=False)
        if fcache is not None and fcache.hits:
            console.print(f"[dim]{fcache.hits:,} unchanged idle temp folder(s) sized from the folder cache; "
                          f"`yuma status --fresh` measures them all again.[/dim]")
        if hist_store is not None:
            try:
                from yuma import fsevents

                fsevents.bookmark(hist_store)  # lets a later `yuma recent` replay FSEvents (macOS)
            except Exception:  # noqa: BLE001
                pass
            try:
                import json as _json

                hist_store.meta_set("last_status", _json.dumps({
                    "ts": time.time(), "rescue_bytes": can_free,
                    "parts": {"stale": stale_b, "scratch": idle_b, "caches": cache_b, "quarantine": qh["bytes"]},
                    "idle_hours": idle_hours, "live_sessions": len(live)}))
            except Exception:  # noqa: BLE001  history only
                pass
            hist_store.close()
        out.done(" | ".join(lines), **data)

    # --- stale ----------------------------------------------------------------------------
    @app.command("stale")
    def stale_cmd(
        idle_hours: float = typer.Option(6, "--idle-hours", help="Folders with nothing written for this long"),
        exclude: list[str] = typer.Option(None, "--exclude", help="Folder name glob to keep; repeatable"),
        top: int = typer.Option(15, "--top", help="Folders listed (0 = all)"),
        execute: bool = typer.Option(False, "--execute", help="Actually remove (default is dry-run)"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
        quarantine: bool = typer.Option(False, "--quarantine", help="Move to the quarantine folder (undo-able)"),
        keep_days: int = typer.Option(14, "--keep-days", help="With --quarantine: purge older quarantine runs"),
    ):
        """Temp folders nobody wrote to for --idle-hours and no process uses, removed whole. Dry-run unless --execute."""
        if execute:
            out.require_yes(yes, "remove stale temp folders")
        fcache = None if execute else _folder_cache()
        with console.status("Measuring temp folders..."):
            folders = stl.find_folders(temp_roots(), _excludes(exclude), cache=fcache)
            _save_cache(fcache)
            stale_f, busy = stl.split(folders, idle_hours, processes())
        t = Table(title=f"Temp folders (stale = nothing written for {idle_hours:g}h, not in use)")
        for col, just in (("Folder", "left"), ("Family", "left"), ("Size", "right"), ("Last write", "right"),
                          ("State", "left")):
            t.add_column(col, justify=just, overflow="fold")
        ranked = sorted(folders, key=lambda f: -f.bytes)
        stale_ids = {f.path for f in stale_f}
        unreadable_f = [f for f in busy if f.unreadable]
        for f in ranked[:top or None]:
            state = ("stale" if f.path in stale_ids else
                     "unreadable (access denied)" if f.unreadable else
                     ("in use: " + ", ".join(f.users[:2]) if f.users else "recent"))
            t.add_row(f.name, f.family, _hb(f.bytes), _ago(f.newest), state)
        console.print(t)
        total = sum(f.bytes for f in stale_f)
        biggest = sorted(stale_f, key=lambda f: -f.bytes)[:4]
        repeats = [(fam, n, b) for fam, n, b in stl.by_family(stale_f) if n > 1 and fam.strip("<>rnd#")][:3]
        summary = (f"stale: {len(stale_f)} folder(s) {_hb(total)} idle {idle_hours:g}h+"
                   + (f"; {len(unreadable_f):,} unreadable (access denied; run elevated)" if unreadable_f else "")
                   + ("; biggest " + ", ".join(f"{f.name} {_hb(f.bytes)}" for f in biggest) if biggest else "")
                   + ("; repeats " + ", ".join(f"{fam} x{n} {_hb(b)}" for fam, n, b in repeats) if repeats else ""))
        console.print(summary)
        data = {"idle_hours": idle_hours, "bytes": total, "unreadable_folders": len(unreadable_f),
                "folders": [{"name": f.name, "family": f.family, "bytes": f.bytes, "last_write": int(f.newest),
                             "state": ("stale" if f.path in stale_ids else
                                       "unreadable" if f.unreadable else
                                       ("in use" if f.users else "recent")),
                             "users": f.users} for f in ranked]}
        if not stale_f or not execute:
            if stale_f:
                console.print("[dim]Dry-run only. Re-run with --execute to remove them.[/dim]")
            out.done(summary + ("; dry-run" if stale_f else ""), **data)
            return
        if not out.confirm(f"{'Quarantine' if quarantine else 'Permanently delete'} {len(stale_f)} folder(s) "
                           f"({_hb(total)})?", yes):
            console.print("Aborted.")
            raise typer.Exit(0)
        q = None
        if quarantine:
            purge(keep_days)
            q = Quarantine()
        from yuma.receipt import free_of, print_receipt

        vol = volume_of(stale_f[0].path)
        free_before = free_of(vol)
        res = clean_target(stl.target_for(stale_f), min_age_days=idle_hours / 24, dry_run=False,
                           audit_logger=AuditLogger(), quarantine=q)
        removed = stl.remove_emptied(stale_f)
        _record(res, q=q)
        print_receipt(console, volume=vol, free_before=free_before, free_after=free_of(vol),
                      parts={"stale": res.bytes_freed}, quarantined=q is not None,
                      stayed=[f"{res.skipped_locked:,} file(s) open or changed"] if res.skipped_locked else None,
                      undo=f"yuma restore {q.run_id}" if q else None, keep_days=keep_days)
        msg = (f"stale: removed {removed} of {len(stale_f)} folder(s), {'quarantined' if q else 'freed'} "
               f"{_hb(res.bytes_freed)}" + (f", {res.skipped_locked} locked" if res.skipped_locked else "")
               + (f"; undo: yuma restore {q.run_id}" if q else ""))
        console.print(f"[bold]{msg}[/bold]")
        out.done(msg, freed=res.bytes_freed, removed=removed, locked=res.skipped_locked, **data)

    # --- builds ---------------------------------------------------------------------------
    @app.command("builds")
    def builds_cmd(
        path: list[Path] = typer.Option(None, "--path", help="Also look under this folder (e.g. your projects); "
                                                              "repeatable"),
        no_temp: bool = typer.Option(False, "--no-temp", help="Only the --path folders, not temp and scratch"),
        idle_minutes: float = typer.Option(30, "--idle-minutes", help="Skip anything written this recently"),
        task_mb: float = typer.Option(bld.TASK_OUTPUT_MB, "--task-mb", help="Claude Code task outputs from this size"),
        min_mb: float = typer.Option(1, "--min-mb", help="Hide smaller finds"),
        max_cost: str = typer.Option(None, "--max-cost", help="Rebuild-cost ceiling: instant | fast | heavy"),
        keep_recent_projects: int = typer.Option(0, "--keep-recent-projects", min=0,
                                                 help="Spare build dirs in the N most recently edited project folders"),
        top: int = typer.Option(20, "--top", help="Rows listed (0 = all)"),
        quarantine: bool = typer.Option(False, "--quarantine", help="Move to quarantine instead of deleting"),
        keep_days: int = typer.Option(14, "--keep-days", help="With --quarantine: purge older quarantine runs"),
        execute: bool = typer.Option(False, "--execute", help="Actually remove (default is dry-run)"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
    ):
        """Rebuildable build output (Cargo target, .next, node_modules\\.cache, __pycache__...) and big task outputs.

        Tools rebuild these on the next build. Live Claude Code sessions are searched too."""
        if max_cost and max_cost not in bld.COST_ORDER:
            out.fail(f"--max-cost must be one of {', '.join(bld.COST_ORDER)}")
        if execute:
            out.require_yes(yes, "remove build output")
        roots = ([] if no_temp else temp_roots()) + [str(p) for p in path or []]
        with console.status("Looking for build output..."):
            found = bld.find_builds(roots) + ([] if no_temp else bld.find_task_outputs(roots, task_mb))
            found = [b for b in found if b.bytes >= min_mb * 1024**2]
            ok, busy = bld.split(found, idle_minutes, processes())
            ok, spared = bld.filter_builds(ok, max_cost=max_cost, keep_recent_projects=keep_recent_projects)
        ok_ids = {b.path for b in ok}
        spared_ids = {b.path for b in spared}
        t = Table(title=f"Rebuildable output (skipped: written in the last {idle_minutes:g} min, or in use)")
        for col, just in (("Path", "left"), ("Kind", "left"), ("Cost", "left"), ("Size", "right"),
                          ("Last write", "right"), ("State", "left")):
            t.add_column(col, justify=just, overflow="fold")
        ranked = sorted(found, key=lambda b: -b.bytes)
        for b in ranked[:top or None]:
            state = ("removable" if b.path in ok_ids else
                     "spared" if b.path in spared_ids else
                     ("in use: " + ", ".join(b.users[:2]) if b.users else "recent"))
            t.add_row(b.path, b.kind, b.cost, _hb(b.bytes), _ago(b.newest), state)
        if found:
            console.print(t)
        total = sum(b.bytes for b in ok)
        kinds: dict[str, int] = {}
        for b in ok:
            kinds[b.kind] = kinds.get(b.kind, 0) + b.bytes
        summary = (f"builds: {len(ok)} removable {_hb(total)}"
                   + (" (" + ", ".join(f"{k} {_hb(v)}" for k, v in sorted(kinds.items(), key=lambda kv: -kv[1])) + ")"
                      if kinds else "") + (f"; {len(busy)} busy" if busy else "")
                   + (f"; {len(spared)} spared" if spared else ""))
        console.print(summary)
        data = {"bytes": total, "items": [{"path": b.path, "kind": b.kind, "cost": b.cost, "bytes": b.bytes,
                                           "last_write": int(b.newest),
                                           "state": "removable" if b.path in ok_ids else (
                                               "spared" if b.path in spared_ids else ("in use" if b.users else "recent")),
                                           "users": b.users} for b in ranked]}
        if not ok or not execute:
            if ok:
                console.print("[dim]Dry-run only. Re-run with --execute to remove them.[/dim]")
            out.done(summary + ("; dry-run" if ok else ""), **data)
            return
        verb = "Move to quarantine" if quarantine else "Permanently delete"
        if not out.confirm(f"{verb} {len(ok)} build folder(s)/file(s) ({_hb(total)})? "
                           f"They are rebuilt on the next build.", yes):
            console.print("Aborted.")
            raise typer.Exit(0)
        q = None
        if quarantine:
            purge(keep_days)
            q = Quarantine()
        from yuma.receipt import free_of, print_receipt

        vol = volume_of(ok[0].path)
        free_before = free_of(vol)
        with AuditLogger() as alog:
            freed, locked = remove_builds(ok, alog, idle_minutes, quarantine=q)
        print_receipt(console, volume=vol, free_before=free_before, free_after=free_of(vol),
                      parts={"builds": freed}, quarantined=q is not None,
                      stayed=[f"{locked:,} in use or changed"] if locked else None,
                      undo=f"yuma restore {q.run_id}" if q else None, keep_days=keep_days)
        try:
            with Store() as store:
                if q is not None and freed:
                    store.record_action("quarantine", f"builds quarantined {_hb(freed)}", target=q.run_id,
                                        reversible=True, undo_data={"run_id": q.run_id}, bytes_quarantined=freed)
                elif freed:
                    store.record_action("builds", f"builds freed {_hb(freed)}", target="builds", bytes_freed=freed)
        except Exception:  # noqa: BLE001
            pass
        msg = (f"builds: {'quarantined' if q else 'freed'} {_hb(freed)}"
               + (f", {locked} locked" if locked else "")
               + (f"; undo: yuma restore {q.run_id}" if q else ""))
        console.print(f"[bold]{msg}[/bold]")
        out.done(msg, freed=freed, locked=locked, quarantine_run=q.run_id if q else None, **data)

    # --- recent ---------------------------------------------------------------------------
    @app.command("recent")
    def recent_cmd(
        drive: str = typer.Option(None, "--drive", help="Drive to look at, e.g. D: (default: the temp drive)"),
        hours: float = typer.Option(24, "--hours", help="Look back this many hours"),
        depth: int = typer.Option(3, "--depth", help="Group by folders this deep"),
        top: int = typer.Option(15, "--top", help="Folders and files listed"),
        method: str = typer.Option("auto", "--method",
                                   help="auto | journal (Windows, admin, fast) | fsevents (macOS, fast) | walk"),
    ):
        """What was written on a drive in the last --hours: new files (real growth) vs changed ones, by folder."""
        if method not in ("auto", "journal", "fsevents", "walk"):
            out.fail("--method must be auto, journal, fsevents or walk")
        roots = temp_roots()
        d = _norm_drive(drive) if drive else (volume_of(roots[0]) if roots else system_volume())
        if not os.path.isdir(d):
            out.fail(f"No drive {d}")
        with console.status(f"Reading what changed on {d} in the last {hours:g}h..."):
            try:
                r = rec.recent(d, hours, depth, method)
            except OSError as e:
                out.fail(f"{'FSEvents' if method == 'fsevents' else 'change journal'}: {e}")
        how = ("change journal" if r.method == "journal" else
               "FSEvents history" if r.method == "fsevents" else
               "folder walk (run elevated for the fast change journal)" if IS_WINDOWS else
               "folder walk (the next runs use the FSEvents history once yuma has a bookmark that old)"
               if sys.platform == "darwin" else "folder walk")
        head = (f"{d.rstrip(chr(92))} last {hours:g}h, {how}, {r.seconds:.0f}s: {r.files:,} files written; "
                f"new {_hb(r.new_bytes)} (growth), changed {_hb(r.modified_bytes)} (their size, not growth)")
        console.print(head)
        t = Table(title=f"By folder ({depth} levels)")
        for col, just in (("Folder", "left"), ("New", "right"), ("Changed (size)", "right"), ("Files", "right")):
            t.add_column(col, justify=just, overflow="fold")
        for k, n, m, f in r.top_folders(top):
            t.add_row(k, _hb(n), _hb(m), f"{f:,}")
        console.print(t)
        big = sorted(r.big, key=lambda h: -h.size)[:top]
        if big:
            bt = Table(title="Files over 100 MB")
            for col, just in (("File", "left"), ("Size", "right"), ("", "left"), ("Written", "right")):
                bt.add_column(col, justify=just, overflow="fold")
            for h in big:
                bt.add_row(h.path, _hb(h.size), "new" if h.new else "changed",
                           datetime.fromtimestamp(h.mtime).strftime("%m-%d %H:%M"))
            console.print(bt)
        for h in r.system:
            console.print(f"[dim]{h.path} {_hb(h.size)}: {rec.SYSTEM_FILES[os.path.basename(h.path).lower()]}, "
                          f"touched by Windows at boot, not growth (`yuma pagefile`, `yuma hibernate`)[/dim]")
        top3 = ", ".join(f"{k} {_hb(n or m)}" for k, n, m, _f in r.top_folders(3))
        out.done(head + (f"; top: {top3}" if top3 else ""), drive=d, hours=hours, method=r.method, files=r.files,
                 new_bytes=r.new_bytes, changed_bytes=r.modified_bytes,
                 folders=[list(x) for x in r.top_folders(top)],
                 big=[[h.path, h.size, h.new, int(h.mtime)] for h in big],
                 system=[[h.path, h.size] for h in r.system])

    # --- relocate -------------------------------------------------------------------------
    @app.command("relocate", hidden=not IS_WINDOWS)
    def relocate_cmd(
        only: str = typer.Option("temp,cargo,npm,pip,uv", "--only", help=f"Comma-separated: {', '.join(rel.GROUPS)}"),
        to: Path = typer.Option(None, "--to", help="Base folder (default: yuma-redirect on the fixed drive with the "
                                                   "most free space)"),
        execute: bool = typer.Option(False, "--execute", help="Write the variables (default only shows the plan)"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
        undo: bool = typer.Option(False, "--undo", help="Put back every variable yuma changed"),
    ):
        """Point TEMP/TMP, CARGO_TARGET_DIR and package caches at another drive (user variables, undo-able)."""
        require("Windows", "yuma relocate")
        reg = rel.RegEnv()
        if undo:
            out.require_yes(yes, "restore the variables")
            if not out.confirm("Restore the environment variables yuma changed?", yes):
                raise typer.Exit(0)
            done = rel.undo(reg)
            for var, val in done:
                console.print(f"{var} = {val}", markup=False)
            out.done(f"relocate: restored {len(done)} variable(s)" if done else "relocate: nothing to undo",
                     restored=done)
            return
        groups = [g.strip().lower() for g in only.split(",") if g.strip()]
        bad = [g for g in groups if g not in rel.GROUPS]
        if bad:
            out.fail(f"Unknown: {', '.join(bad)}. Choose from {', '.join(rel.GROUPS)}")
        base = str(to) if to else rel.default_base()
        if not base:
            out.fail("No other fixed drive found; pass --to")
        changes = rel.plan(base, groups, reg)
        t = Table(title=f"Relocate to {base} (only programs started afterwards see it; nothing is moved)")
        for col in ("Group", "Variable", "Now", "New"):
            t.add_column(col, overflow="fold")
        for c in changes:
            t.add_row(c.group, c.var, c.current or "(unset)", "already" if c.done else c.target)
        console.print(t)
        todo = [c for c in changes if not c.done]
        data = {"base": base, "changes": [{"var": c.var, "now": c.current, "new": c.target, "done": c.done}
                                          for c in changes]}
        if not todo or not execute or not to:
            hint = ("Nothing to change." if not todo else
                    f"Plan only. To apply: yuma relocate --to {base} --execute (pick the drive yourself: a USB disk "
                    f"that is unplugged later breaks every program's temp folder). Undo with --undo.")
            console.print(f"[dim]{hint}[/dim]")
            out.done(f"relocate: {len(todo)} variable(s) to point at {base}" + ("; plan only, apply needs --to" if todo
                                                                               else ""), **data)
            return
        out.require_yes(yes, "change environment variables")
        if not out.confirm(f"Set {len(todo)} user variable(s) under {base}?", yes):
            raise typer.Exit(0)
        applied = rel.apply(todo, reg)
        try:
            with Store() as store:
                store.add_event("relocate", f"pointed {len(applied)} variable(s) under {base}",
                                data={"base": base, "vars": [c.var for c in applied]})
                store.record_action("relocate", f"relocated {len(applied)} env var(s) to {base}",
                                    target=base, reversible=True, undo_data={"base": base})
        except Exception:  # noqa: BLE001
            pass
        console.print(f"[green]Set {len(applied)} variable(s).[/green] Open a new terminal (or sign out and in) for "
                      f"programs to use them. Old folders stay until cleaned: `yuma clean`, `yuma caches --execute`. "
                      f"Undo: yuma relocate --undo")
        out.done(f"relocate: set {len(applied)} variable(s) under {base}; undo: yuma relocate --undo", **data)

    # --- pagefile -------------------------------------------------------------------------
    @app.command("pagefile", hidden=not IS_WINDOWS)
    def pagefile_cmd():
        """Page file size per drive, its use since boot, and what a smaller one would give back. Read-only."""
        require("Windows", "yuma pagefile")
        with console.status("Reading page file settings..."):
            pi = pagefile.info()
        max_commit = None
        try:
            with Store() as store:
                max_commit = store.mem_max_commit_pct(time.time() - 7 * 86400)
        except Exception:  # noqa: BLE001
            pass
        mode = {True: "managed by Windows", False: "custom size", None: "unknown"}[pi.auto]
        lines = [f"Page file {mode}; RAM {_hb(pi.ram)}"]
        for f in pi.files:
            lines.append(f"{f.path}: {_hb(f.bytes)} on disk, in use {_hb(f.used)}, peak since boot {_hb(f.peak)}")
        if not pi.files:
            lines.append("No pagefile.sys found.")
        if not pi.measured and pi.files:
            lines.append("Note: Windows usage counters could not be read; skipping shrink recommendation for safety.")
        elif max_commit is not None and max_commit >= 85.0:
            lines.append(f"Note: Commit charge reached {max_commit:.0f}% in the last 7 days; keeping current pagefile.")
        sug = pi.suggestion(max_commit_pct=max_commit)
        if sug:
            lines.append(f"Suggestion: a custom size of about {_hb(sug[0])} would give back ~{_hb(sug[1])}. "
                         f"Too small and programs crash when memory runs out; keep it if you run heavy workloads.")
        for ln in lines:
            console.print(ln, markup=False, highlight=False)
        if sug:
            for ln in pagefile.HOW_TO:
                console.print(f"[dim]{ln}[/dim]", markup=True, highlight=False)
        out.done(" | ".join(lines[:1 + len(pi.files)]) + (f" | could give back ~{_hb(sug[1])}" if sug else ""),
                 auto=pi.auto, ram=pi.ram, measured=pi.measured, max_commit_pct=max_commit,
                 files=[vars(f) for f in pi.files],
                 suggest_bytes=sug[0] if sug else None, gain_bytes=sug[1] if sug else None)

    # --- rescue ---------------------------------------------------------------------------
    def plan_rescue(roots, idle_hours: float, min_age_days: float, skipped: set, excludes: list[str],
                    goal_gb: float, execute: bool, include_trash: bool = False, status_cb=None) -> dict:
        """Measure everything a rescue could free and choose what goes. Returns the plan as a dict."""
        from yuma.inventory import ProcessSnapshot, rank_for_goal

        def _phase(msg: str) -> None:
            if status_cb is not None:
                status_cb(msg)

        psnap = ProcessSnapshot.capture()
        procs = psnap.live_procs()
        fcache = _folder_cache(fresh=execute)  # a plan acted on right away is measured afresh
        # stale folders, sessions and caches are independent walks: run them side by side
        with ThreadPoolExecutor(max_workers=min(3, io_threads(3))) as pool:
            f_folders = pool.submit(stl.find_folders, roots, excludes, cache=fcache)
            f_scratch = pool.submit(gather_scratch, procs, idle_hours)
            f_caches = pool.submit(devcache.survey, list(devcache.CACHES.values()), devcache.SIZE_TTL_S)
            folders = f_folders.result()
            sessions, idle_s, _active = f_scratch.result()
            caches = [c for c in f_caches.result() if c.clearable]
        _save_cache(fcache)
        _phase("Planning: checking open files and build outputs...")
        stale_f, busy_f = stl.split(folders, idle_hours, procs)
        unreadable_f = [f for f in busy_f if f.unreadable]
        going = [f.path for f in stale_f] + [s.path for s in idle_s]
        skip_builds = going + [f.path for f in unreadable_f]
        builds_all = bld.find_builds(roots, skip_under=skip_builds) + [
            b for b in bld.find_task_outputs(roots) if not any(b.path.startswith(p + os.sep) for p in skip_builds)]
        builds_ok, _busy_b = bld.split(builds_all, 30, procs)
        _phase("Planning: scanning remaining temp files...")
        # temp files: whatever the stale folders, unreadable folders and builds do not already cover
        # Leading backslash anchors each name literally at the scan root (never matches nested folders).
        temp_ex = excludes + ["\\" + f.name for f in stale_f] + ["\\" + f.name for f in unreadable_f] + [
            os.path.relpath(b.path, r) for b in builds_ok for r in roots
            if os.path.normcase(b.path).startswith(os.path.normcase(r) + os.sep) and not b.is_file]
        temp_plan = CleanPlan()  # --execute deletes from this list instead of walking temp again
        temp_pre = clean_target(TARGET_REGISTRY["temp"], min_age_days=min_age_days, dry_run=True,
                                excludes=temp_ex, walk_threads=8, collect_plan=temp_plan)
        temp_bytes = temp_pre.bytes_freed
        # Reusable CleanPlans for stale and scratch when executing, so --execute does not walk again
        stale_plan = CleanPlan() if (execute and stale_f and "stale" not in skipped) else None
        if stale_plan is not None:
            clean_target(stl.target_for(stale_f), min_age_days=idle_hours / 24, dry_run=True, collect_plan=stale_plan)
        scratch_plan = CleanPlan() if (execute and idle_s and "scratch" not in skipped) else None
        if scratch_plan is not None:
            clean_target(scratch.target_for(idle_s), min_age_days=idle_hours / 24, dry_run=True,
                         collect_plan=scratch_plan)

        goal_info = None
        if goal_gb > 0:
            goal_info = rank_for_goal(
                [] if "stale" in skipped else stale_f,
                None if "temp" in skipped else temp_plan,
                [] if "scratch" in skipped else idle_s,
                [] if "builds" in skipped else builds_ok,
                [] if "caches" in skipped else caches,
                int(goal_gb * 1024**3),
            )
            ch = goal_info["chosen"]
            if len(ch["stale"]) != len(stale_f):
                stale_plan = None
            stale_f = ch["stale"]
            if not ch["temp"]:
                temp_bytes = 0
                temp_plan = CleanPlan()
            if len(ch["scratch"]) != len(idle_s):
                scratch_plan = None
            idle_s = ch["scratch"]
            builds_ok = ch["builds"]
            caches = ch["caches"]

        partial_caches = any(c.cache.partial_clear for c in caches)
        cache_label = ("package caches (up to): " if partial_caches else "package caches: ") + ", ".join(
            c.cache.name for c in caches)
        steps = [
            ("stale", f"{len(stale_f)} temp folder(s) idle {idle_hours:g}h+", sum(f.bytes for f in stale_f)),
            ("temp", f"temp files older than {min_age_days:g}d", temp_bytes),
            ("scratch", f"{len(idle_s)} Claude Code session(s) idle {idle_hours:g}h+", sum(s.bytes for s in idle_s)),
            ("builds", f"{len(builds_ok)} build folder(s) / task output(s)", sum(b.bytes for b in builds_ok)),
            ("caches", cache_label, sum(c.bytes for c in caches)),
        ]
        trash_note = ""
        if include_trash and "trash" not in skipped:
            from yuma import trash

            t = trash.info()
            if t.bytes:
                steps.append(("trash", f"the Trash / Recycle Bin ({t.items or '?'} items, not undo-able)", t.bytes))
            elif t.bytes is None:
                trash_note = f"Trash: {t.note}; `yuma trash --empty` empties it anyway"
        steps = [s for s in steps if s[0] not in skipped and s[2] > 0]

        live = sorted((s for s in sessions if s.live), key=lambda s: -s.bytes)
        held_f = sorted((f for f in busy_f if not f.unreadable and f.bytes >= 100 * 1024**2), key=lambda f: -f.bytes)
        left = [f"session {s.id[:8]} ({s.project}) {_hb(s.bytes)}: in use by {', '.join(s.users[:2])}" for s in live]
        left += [f"temp {f.name} {_hb(f.bytes)}: " + ("in use by " + ", ".join(f.users[:2]) if f.users
                                                      else f"written {_ago(f.newest)} ago") for f in held_f[:5]]
        if unreadable_f:
            left.append(f"{len(unreadable_f):,} temp folder(s) unreadable (access denied; run elevated to inspect/clean)")
        recent_s = sorted((s for s in sessions if not s.live and s not in idle_s and s.bytes >= 100 * 1024**2),
                          key=lambda s: -s.bytes)
        left += [f"session {s.id[:8]} ({s.project}) {_hb(s.bytes)}: written {_ago(s.last_active)} ago"
                 for s in recent_s[:5]]
        left += [f"{p} {_hb(b)}: {_sys_file_hint(p)}"
                 for p, b in pagefile._sys_files(SYSTEM_NAMES) if b >= 1024**3 and
                 volume_of(p) == volume_of(roots[0])] if roots else []
        if trash_note:
            left.append(trash_note)
        return {"steps": steps, "stale": stale_f, "temp_plan": temp_plan, "temp_ex": temp_ex, "sessions": idle_s,
                "builds": builds_ok, "caches": caches, "left": left, "stale_plan": stale_plan,
                "scratch_plan": scratch_plan, "goal_info": goal_info,
                "cached_folders": fcache.hits if fcache else 0}

    def _written_since(paths: list[str], since: float) -> bool:
        """Did any of these (a folder, its newest files from the plan) change after `since`?
        A cheap stand-in for measuring again: the files a running job writes are the newest ones."""
        for p in paths:
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if max(st.st_mtime, st.st_ctime) > since:
                return True
        return False

    def plan_from_saved(plan_id: str) -> tuple[dict, dict]:
        """A saved plan, with everything that could have changed since asked again: a folder,
        session or build output that some process started using, or that was written since the
        plan (the folder itself, its newest files, a session's transcript), drops out."""
        from yuma import plans
        from yuma.inventory import ProcessSnapshot
        from yuma.live import users_many

        try:
            saved = plans.load(plan_id)
        except plans.PlanError as e:
            out.fail(str(e))
        procs = ProcessSnapshot.capture().live_procs()
        made = float(saved["created"])
        left = list(saved["left"])
        stale_f = []
        for f, users in zip(saved["stale"], users_many([(f.path, f.newest_files) for f in saved["stale"]], procs)):
            f.users = users
            if users:
                left.append(f"temp {f.name} {_hb(f.bytes)}: in use now by {', '.join(users[:2])}")
            elif _written_since([f.path, *f.newest_files], made):
                left.append(f"temp {f.name} {_hb(f.bytes)}: written since the plan")
            else:
                stale_f.append(f)
        sessions = saved["sessions"]
        scratch.mark_live(sessions, procs)
        idle_s = []
        for s in sessions:
            resumed = scratch._transcript_mtime(s.project, s.id, None) > made
            if s.live:
                left.append(f"session {s.id[:8]} ({s.project}) {_hb(s.bytes)}: in use now by {', '.join(s.users[:2])}")
            elif resumed or _written_since([s.path, *s.newest_files], made):
                left.append(f"session {s.id[:8]} ({s.project}) {_hb(s.bytes)}: active again since the plan")
            else:
                idle_s.append(s)
        builds_ok, busy_b = bld.split(saved["builds"], 30, procs)
        left += [f"{b.path} {_hb(b.bytes)}: in use" for b in busy_b]
        fresh_b = [b for b in builds_ok if _written_since([b.path, *b.newest_files], made)]
        left += [f"{b.path} {_hb(b.bytes)}: written since the plan" for b in fresh_b]
        builds_ok = [b for b in builds_ok if b not in fresh_b]
        named = [devcache.CACHES[n] for n in saved["caches"] if n in devcache.CACHES]
        caches = [c for c in devcache.survey(named, devcache.SIZE_TTL_S) if c.clearable] if named else []
        temp_plan = saved["temp"]
        sizes = {"stale": sum(f.bytes for f in stale_f), "scratch": sum(s.bytes for s in idle_s),
                 "builds": sum(b.bytes for b in builds_ok), "caches": sum(c.bytes for c in caches),
                 "temp": sum(it[1] for it in temp_plan.items) if temp_plan is not None else None}
        steps = []
        for name, what, b in saved["steps"]:
            now_b = sizes.get(name)
            steps.append((name, what, b if now_b is None else now_b))
        steps = [s for s in steps if s[2] > 0]
        ctx = {"steps": steps, "stale": stale_f, "temp_plan": temp_plan, "temp_ex": saved["temp_ex"],
               "sessions": idle_s, "builds": builds_ok, "caches": caches, "left": left, "stale_plan": None,
               "scratch_plan": None, "goal_info": None, "cached_folders": 0}
        return ctx, saved

    def pick_steps(steps: list, goal_bytes: int) -> list:
        """rescue -i: number the steps and let the user type which ones run."""
        console.print("[bold]Pick the steps to run:[/bold]")
        for i, (name, what, b) in enumerate(steps, 1):
            console.print(f"  {i}  {name:<8} {_hb(b):>10}  {what}", markup=False, highlight=False)
        while True:
            raw = typer.prompt("Steps (e.g. 1,3 or 1-3; Enter = all, 0 = none)", default="all", show_default=False)
            try:
                chosen = out.parse_pick(raw, len(steps))
            except ValueError as e:
                console.print(f"[red]{e}[/red]")
                continue
            picked = [steps[i - 1] for i in chosen]
            total = sum(b for _n, _w, b in picked)
            note = ""
            if goal_bytes:
                note = (f", goal {_hb(goal_bytes)} met" if total >= goal_bytes
                        else f", {_hb(goal_bytes - total)} short of the {_hb(goal_bytes)} goal")
            console.print(f"[dim]{len(picked)} step(s), about {_hb(total)}{note}[/dim]")
            return picked

    @app.command("rescue")
    def rescue_cmd(
        idle_hours: float = typer.Option(6, "--idle-hours", help="Temp folders and sessions idle this long go whole"),
        min_age_days: float = typer.Option(1, "--min-age-days", help="Other temp files older than this go"),
        skip: str = typer.Option("", "--skip", help="Comma-separated steps to leave out: "
                                                    "stale,temp,scratch,builds,caches"),
        exclude: list[str] = typer.Option(None, "--exclude", help="Temp name glob to keep; repeatable"),
        goal_gb: float = typer.Option(0.0, "--goal", min=0.0,
                                      help="Goal-seeking mode: stop once this many GB are freed (e.g. --goal 10)"),
        quarantine: bool = typer.Option(False, "--quarantine", help="Move files to quarantine instead of deleting"),
        keep_days: int = typer.Option(14, "--keep-days", help="With --quarantine: purge older quarantine runs"),
        execute: bool = typer.Option(False, "--execute", help="Actually free the space (default is the plan)"),
        yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt"),
        plan_id: str = typer.Option(None, "--plan", help="With --execute: do exactly this saved plan (the id the "
                                                         "plan run printed, or 'last') instead of planning again",
                                    autocompletion=complete.plans),
        interactive: bool = typer.Option(False, "--interactive", "-i",
                                         help="Choose which steps run, then confirm (implies --execute)"),
        explain: bool = typer.Option(False, "--explain", help="Say which safety checks each step passes"),
        include_trash: bool = typer.Option(False, "--trash", help="Also empty the Trash / Recycle Bin (not undo-able)"),
    ):
        """Free the system drive now: stale temp folders, old temp files, idle sessions, build output, caches.

        One plan, one confirmation. Anything in use or written recently stays, and is listed at the end.
        The plan is saved: `--execute --plan last` does exactly that plan without measuring again."""
        if interactive:
            if out.machine() or not out.can_prompt():
                out.fail("--interactive needs someone to answer; use --skip to choose steps in a script",
                         out.EXIT_NEEDS_YES)
            execute = True
        if plan_id and not execute:
            out.fail("--plan executes a saved plan: add --execute (a plan run without it prints the plan and its id)")
        if execute and not interactive:
            out.require_yes(yes, "free the space")
        skipped = {s.strip() for s in skip.split(",") if s.strip()}
        bad = skipped - set(STEP_SAFETY)
        if bad:
            out.fail(f"--skip: unknown step(s) {', '.join(sorted(bad))}; steps are {', '.join(STEP_SAFETY)}")
        roots = temp_roots()
        saved = None
        if plan_id:
            with console.status("Loading the saved plan and checking what is in use now..."):
                ctx, saved = plan_from_saved(plan_id)
            p = saved["params"]
            idle_hours, min_age_days = p["idle_hours"], p["min_age_days"]
            goal_gb = p.get("goal_gb", 0.0)
            # what is said now still counts: --skip leaves a saved step out, and the Trash (not
            # undo-able) is only emptied when --trash is given again
            dropped = [n for n, _w, _b in ctx["steps"] if n in skipped or (n == "trash" and not include_trash)]
            ctx["steps"] = [s for s in ctx["steps"] if s[0] not in dropped]
            console.print(f"[dim]Saved plan {saved['id']}, made {saved['age_s'] / 60:.0f} min ago"
                          + (f"; left out now: {', '.join(dropped)}" if dropped else "") + ".[/dim]")
        else:
            with console.status("Planning: temp folders, Claude Code sessions, build output, caches...") as st:
                ctx = plan_rescue(roots, idle_hours, min_age_days, skipped, _excludes(exclude), goal_gb, execute,
                                  include_trash, status_cb=st.update)
        steps, goal_info, left = ctx["steps"], ctx["goal_info"], ctx["left"]

        t = Table(title="yuma rescue: plan" + (f" (goal {goal_gb:g} GB)" if goal_gb > 0 else ""))
        for col, just in (("Step", "left"), ("What", "left"), ("Size", "right")):
            t.add_column(col, justify=just, overflow="fold")
        for name, what, b in steps:
            t.add_row(name, what, _hb(b))
        total = sum(b for _n, _w, b in steps)
        console.print(t)
        console.print(f"[bold]Plan: about {_hb(total)}[/bold]"
                      + (f" [dim](goal {'met' if goal_info['met'] else 'partially met'})[/dim]" if goal_info else ""))
        if explain:
            console.print("[bold]Why each step is safe:[/bold]")
            for name, _what, _b in steps:
                console.print(f"  {name}: {STEP_SAFETY[name]}", markup=False, highlight=False)
        if ctx["cached_folders"]:
            console.print(f"[dim]{ctx['cached_folders']:,} unchanged idle temp folder(s) sized from the folder "
                          f"cache (an estimate; every file is checked again when removed).[/dim]")
        if left:
            console.print("[bold]Stays (in use, recent, or a system setting):[/bold]")
            for ln in left:
                console.print("  " + ln, markup=False, highlight=False)
        data = {"plan": [{"step": n, "what": w, "bytes": b} for n, w, b in steps], "plan_bytes": total, "left": left,
                **({"goal_gb": goal_gb, "goal_met": goal_info["met"]} if goal_info else {})}
        if not steps or not execute:
            if steps:
                from yuma import plans

                try:
                    pid = plans.save(params={"idle_hours": idle_hours, "min_age_days": min_age_days,
                                             "goal_gb": goal_gb, "skip": sorted(skipped)},
                                     steps=steps, stale=ctx["stale"], temp_plan=ctx["temp_plan"],
                                     temp_ex=ctx["temp_ex"], sessions=ctx["sessions"], builds=ctx["builds"],
                                     caches=[c.cache.name for c in ctx["caches"]], left=left)
                    data["plan_id"] = pid
                    console.print(f"[dim]Plan only, saved as {pid}. `yuma rescue --execute --plan {pid}` (or "
                                  f"`--plan last`) does exactly this within {plans.PLAN_TTL_S / 60:.0f} min, "
                                  f"without measuring again.[/dim]")
                except OSError as e:
                    console.print(f"[dim]Plan only (not saved: {e}). Re-run with --execute to free it.[/dim]")
            out.done(f"rescue: plan {_hb(total)} (" + ", ".join(f"{n} {_hb(b)}" for n, _w, b in steps) + ")"
                     + (f"; {len(left)} item(s) stay" if left else "")
                     + (f"; plan {data['plan_id']}" if data.get("plan_id") else "")
                     + ("; plan only" if steps else ""), **data)
            return
        if interactive:
            steps = pick_steps(steps, int(goal_gb * 1024**3))
            if not steps:
                console.print("Nothing picked.")
                raise typer.Exit(0)
            total = sum(b for _n, _w, b in steps)
        verb = "Quarantine (undo-able)" if quarantine else "Permanently delete"
        if not out.confirm(f"{verb} about {_hb(total)} in {len(steps)} step(s)?", yes and not interactive):
            console.print("Aborted.")
            raise typer.Exit(0)

        from yuma.owners import shared_index

        stale_f, idle_s, builds_ok, caches = ctx["stale"], ctx["sessions"], ctx["builds"], ctx["caches"]
        drive = volume_of(roots[0]) if roots else system_volume()
        q = None
        freed: dict[str, int] = {}
        caches_detail: dict[str, dict] = {}
        cache_failures: list[str] = []
        locked_n = 0
        from yuma.fsio import state_lock
        clean_lock = state_lock("clean")
        if not clean_lock.acquire_wait(timeout_s=10.0):
            out.fail("Another yuma clean or rescue is already running; wait for it to finish.")
        try:
            free_before = shutil.disk_usage(drive).free
            if quarantine:
                purge(keep_days)
                q = Quarantine()
            with AuditLogger() as audit, shared_index(roots):
                for name, _what, _b in steps:
                    step_note = ""
                    with console.status(f"rescue: {name}...") as st:
                        if name == "stale":
                            r = clean_target(stl.target_for(stale_f), min_age_days=idle_hours / 24, dry_run=False,
                                             audit_logger=audit, quarantine=q, plan=ctx["stale_plan"])
                            stl.remove_emptied(stale_f)
                            _record(r, q=q)
                            freed[name], locked_n = r.bytes_freed, locked_n + r.skipped_locked
                        elif name == "temp":
                            r = clean_target(TARGET_REGISTRY["temp"], min_age_days=min_age_days, dry_run=False,
                                             audit_logger=audit, excludes=ctx["temp_ex"], plan=ctx["temp_plan"],
                                             quarantine=q)
                            _record(r, q=q)
                            freed[name], locked_n = r.bytes_freed, locked_n + r.skipped_locked
                        elif name == "scratch":
                            r = clean_target(scratch.target_for(idle_s), min_age_days=idle_hours / 24, dry_run=False,
                                             audit_logger=audit, quarantine=q, plan=ctx["scratch_plan"])
                            scratch.remove_emptied(idle_s)
                            _record(r, q=q)
                            freed[name], locked_n = r.bytes_freed, locked_n + r.skipped_locked
                        elif name == "builds":
                            freed[name], got_locked = remove_builds(builds_ok, audit, 30, quarantine=q)
                            locked_n += got_locked
                        elif name == "trash":
                            from yuma import trash

                            _ok, _detail, freed[name] = trash.empty(audit)
                        elif name == "caches":
                            remaining = {c.cache.name for c in caches}
                            def _on_cache_done(c: devcache.CacheStatus, _res: devcache.ClearResult) -> None:
                                remaining.discard(c.cache.name)
                                if remaining:
                                    st.update(f"rescue: caches (running: {', '.join(sorted(remaining))})...")

                            results = devcache.clear_many(caches, on_done=_on_cache_done)
                            n = 0
                            parts = []
                            for c, res in zip(caches, results):
                                n += res.freed
                                caches_detail[res.name] = {"before": res.bytes_before, "after": res.bytes_after,
                                                           "freed": res.freed, "ok": res.ok, "detail": res.detail}
                                if res.freed:
                                    audit.log_delete(f"cache_{res.name}", c.path, res.freed)
                                if not res.ok:
                                    cache_failures.append(f"{res.name} cache clear failed ({res.detail})")
                                parts.append(f"{res.name} {_hb(res.freed)}" + ("" if res.ok else " [failed]"))
                            audit.flush()
                            freed[name] = n
                            if parts:
                                step_note = " (" + ", ".join(parts) + ")"
                    console.print(f"  {name}: {'quarantined' if (q and name not in ('caches', 'trash')) else 'freed'} "
                                  f"{_hb(freed[name])}{step_note}", markup=False, highlight=False)
        finally:
            clean_lock.release()
        if saved is not None:
            from yuma import plans

            plans.consume(saved["id"])
        free_after = shutil.disk_usage(drive).free
        total_freed = sum(freed.values())
        msg = (f"rescue: {'quarantined' if q else 'freed'} {_hb(total_freed)} ("
               + ", ".join(f"{k} {_hb(v)}" for k, v in freed.items()) + f"); {volume_label(drive)} free "
               f"{_hb(free_before)} -> {_hb(free_after)}"
               + (f"; undo: yuma restore {q.run_id}" if q else ""))
        console.print(f"[bold]{msg}[/bold]")
        try:
            with Store() as store:
                store.add_event("rescue", msg, key="rescue", data={"freed": freed, "bytes": total_freed,
                                                                   "quarantine_run": q.run_id if q else None})
                gone = sum(v for k, v in freed.items() if k in ("caches", "trash"))  # never quarantined
                moved = total_freed - gone if q is not None else 0
                if moved:
                    store.record_action("quarantine", f"rescue quarantined {_hb(moved)}", target=q.run_id,
                                        reversible=True, undo_data={"run_id": q.run_id}, bytes_quarantined=moved)
                if total_freed - moved:
                    store.record_action("rescue", msg, target="rescue", bytes_freed=total_freed - moved)
        except Exception:  # noqa: BLE001  history only
            pass
        from yuma.receipt import print_receipt

        stayed = ([f"{len(left)} item(s) in use or recent (listed above)"] if left else []) + (
            [f"{locked_n:,} file(s) open or changed since the scan"] if locked_n else []) + cache_failures
        print_receipt(console, volume=drive, free_before=free_before, free_after=free_after, parts=freed,
                      quarantined=q is not None, stayed=stayed, undo=f"yuma restore {q.run_id}" if q else None,
                      keep_days=keep_days)
        out.done(msg, freed=freed, free_before=free_before, free_after=free_after,
                 quarantine_run=q.run_id if q else None, plan_id=saved["id"] if saved else None,
                 **({"caches_detail": caches_detail} if caches_detail else {}), **data)

    _COMMANDS["rescue"] = rescue_cmd
