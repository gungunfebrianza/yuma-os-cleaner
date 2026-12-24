"""`yuma` with no command: one screen with free space, its trend, and the next three things worth doing.

It has to answer in well under a second, so it measures nothing big: free space per volume, the
trend yuma already recorded, the last `yuma status` (what a rescue would free and when that was
measured), cache sizes remembered from the last measurement, the quarantine, and whether watch
is set up. Each suggestion carries its exact command and what it is expected to give back.
"""
import json
import os
import shutil
import time
from dataclasses import dataclass

from yuma.receipt import free_bar, hb

STATUS_FRESH_S = 6 * 3600  # a `status` result older than this is not used for sizes


@dataclass
class Action:
    command: str
    gain: int  # bytes expected back, 0 when it is not about space
    why: str
    urgency: int = 0  # higher first; ties go to the bigger gain


def _ago(ts: float, now: float) -> str:
    s = max(0.0, now - ts)
    return f"{s / 60:.0f} min ago" if s < 3600 else f"{s / 3600:.0f} h ago" if s < 86400 else f"{s / 86400:.0f} d ago"


def _watch_installed() -> bool:
    from yuma.platforms import IS_LINUX, IS_MAC

    if IS_MAC:
        from yuma import launchd

        return os.path.exists(os.path.expanduser(f"~/Library/LaunchAgents/{launchd.LABEL}.plist"))
    if IS_LINUX:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
        return os.path.exists(os.path.join(base, "systemd", "user", "yuma-watch.timer"))
    try:
        import subprocess

        r = subprocess.run(["schtasks", "/Query", "/TN", "yuma-watch"], capture_output=True, timeout=10,
                           stdin=subprocess.DEVNULL, creationflags=0x08000000)
        return r.returncode == 0
    except (OSError, ValueError):
        return False


def gather(now: float | None = None) -> dict:
    """Everything the home screen shows, as plain data (also what --json prints)."""
    from yuma import trend
    from yuma.paths import temp_roots
    from yuma.platforms import volume_label, volume_of, volumes
    from yuma.policy import is_paused, load_policy, PolicyError
    from yuma.store import Store

    now = now if now is not None else time.time()
    roots = temp_roots()
    temp_vol = volume_of(roots[0]) if roots else ""
    try:
        pol = load_policy()
    except PolicyError:
        pol = None
    low_gb = pol.low_disk_gb if pol else 10.0
    drives, actions = [], []
    last = None
    try:
        store = Store()
    except Exception:  # noqa: BLE001
        store = None
    try:
        seen: list = []
        vols = volumes()
        vols = sorted(vols, key=lambda v: v != temp_vol)  # the temp drive first: the one that matters
        for v in vols:
            try:
                du = shutil.disk_usage(v)
            except OSError:
                continue
            from yuma.platforms import IS_WINDOWS, same_space

            if not IS_WINDOWS and v != temp_vol and any(same_space((du.total, du.free), s) for s in seen):
                continue
            seen.append((du.total, du.free))
            line, fc = "", None
            if store is not None:
                try:
                    trend.record(store, v, du.free, du.total, now)
                    line, fc = trend.summary(trend.history(store, v, temp_volume=temp_vol, now=now))
                except Exception:  # noqa: BLE001
                    pass
            drives.append({"drive": volume_label(v), "free": du.free, "total": du.total, "trend": line,
                           "days_to_full": fc.days_to_full if fc else None, "temp": v == temp_vol})
        if store is not None:
            try:
                last = json.loads(store.meta_get("last_status") or "null")
            except (ValueError, TypeError):
                last = None
    finally:
        if store is not None:
            store.close()

    temp_drive = next((d for d in drives if d["temp"]), drives[0] if drives else None)
    low = bool(temp_drive and temp_drive["free"] < low_gb * 1024**3)
    fresh = bool(last and isinstance(last, dict) and 0 <= now - last.get("ts", 0) <= STATUS_FRESH_S)
    if fresh:
        parts = {k: v for k, v in (last.get("parts") or {}).items() if v}
        rescue_b = int(last.get("rescue_bytes") or 0)
        if rescue_b >= 100 * 1024**2:
            what = ", ".join(f"{k} {hb(v)}" for k, v in sorted(parts.items(), key=lambda kv: -kv[1]))
            actions.append(Action("yuma rescue", rescue_b, f"{what} (measured {_ago(last['ts'], now)}; shows the plan "
                                                           f"first)", urgency=2 if low else 1))
    else:
        actions.append(Action("yuma status", 0, "measure temp, sessions and caches (then this screen can say what "
                                                "a rescue would give back)", urgency=2 if low else 0))
    try:
        # Sizes come from the last `status` (measuring every quarantine run would make this screen
        # as slow as the quarantine is big); the run folders' times alone say when one purges.
        from yuma.quarantine import list_runs

        keep = pol.keep_days if pol else 14
        runs = list_runs()
        q_bytes = int((last.get("parts") or {}).get("quarantine", 0)) if fresh else 0
        if runs and q_bytes >= 50 * 1024**2:
            oldest = min(r.stat().st_mtime for r in runs)
            nxt = keep - (now - oldest) / 86400
            actions.append(Action("yuma purge", q_bytes, f"{len(runs)} quarantine run(s) still hold the space; the "
                                                          f"oldest purges itself in {max(0, nxt):.0f} d",
                                  urgency=1 if low else 0))
    except Exception:  # noqa: BLE001
        pass
    if temp_drive and temp_drive["days_to_full"] is not None and temp_drive["days_to_full"] < 30:
        actions.append(Action("yuma forecast", 0, f"{temp_drive['drive']} fills in about "
                                                  f"{temp_drive['days_to_full']:.0f} days at this rate: what if...",
                              urgency=2))
    try:
        from yuma.platforms import IS_MAC

        if IS_MAC:
            from yuma import macspace

            snaps = macspace.cached_local_snapshots()
            if snaps:
                actions.append(Action("yuma space", 0, f"{len(snaps)} local Time Machine snapshot(s) hold "
                                                       f"purgeable space macOS frees on its own", urgency=0))
    except Exception:  # noqa: BLE001
        pass
    if not _watch_installed():
        actions.append(Action("yuma watch --install", 0, "keeps the trend, warns before the disk fills, "
                                                         "suggests cleanups (observe-only until you add rules)"))
    if is_paused():
        actions.append(Action("yuma resume", 0, "automatic actions are paused", urgency=1))
    actions.sort(key=lambda a: (-a.urgency, -a.gain))
    return {"drives": drives, "low": low, "low_disk_gb": low_gb, "status_ts": last.get("ts") if last else None,
            "actions": [a.__dict__ for a in actions[:3]], "more": len(actions) > 3}


def render(console, data: dict) -> None:
    from yuma import platforms, trend

    ascii_only = not trend.can_draw_blocks(console)
    console.print(f"[bold]yuma[/bold] [dim]· {platforms.NAME} · {time.strftime('%Y-%m-%d %H:%M')}[/dim]")
    for d in data["drives"]:
        t = d["trend"]
        if ascii_only and t:
            t = t.translate(str.maketrans(trend.BLOCKS, trend.ASCII_BLOCKS))
        style = "red" if d["temp"] and data["low"] else ""
        line = (f"{d['drive']:<4} {hb(d['free'])} free of {hb(d['total'])}  {free_bar(d['free'], d['total'])}"
                + (f"  {t}" if t else ""))
        console.print(f"[{style}]{line}[/{style}]" if style else line, highlight=False,
                      markup=bool(style))
    if data["low"]:
        console.print(f"[red]Low disk: under {data['low_disk_gb']:g} GB free on the temp drive.[/red]")
    if data["actions"]:
        console.print()
        console.print("[bold]Next[/bold]")
        width = max(len(a["command"]) for a in data["actions"])
        gw = max((len(f"~{hb(a['gain'])}") for a in data["actions"] if a["gain"]), default=0)
        for i, a in enumerate(data["actions"], 1):
            gain = (f"~{hb(a['gain'])}" if a["gain"] else "").rjust(gw)
            console.print(f"  {i}  {a['command']:<{width}}  " + (f"{gain}  " if gw else "") + a["why"],
                          markup=False, highlight=False)
    console.print()
    console.print("[dim]yuma status (full picture) · yuma rescue (plan) · yuma history · yuma --help[/dim]")
