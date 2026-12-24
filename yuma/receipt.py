"""The space receipt: how every command that frees space ends.

    / free  196.7 GB -> 201.2 GB  (+4.5 GB)  [##########----------] 22% free
    freed   stale 1.1 GB · temp 2.0 GB · caches 1.4 GB
    stayed  2 sessions in use · 12 locked files (40 MB): yuma clean --explain
    undo    yuma restore 20261224-153012 (kept 14 days)
    so far  yuma has freed 212.4 GB since 2026-10-01

Human output only: --json and --brief already carry the same numbers in their own fields.
"""
import shutil
from datetime import datetime

BAR = 20


def hb(n: float) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def free_bar(free: int, total: int, width: int = BAR) -> str:
    """[#####---------------] for the used share; ASCII, so every console and log shows it."""
    if total <= 0:
        return ""
    used = min(width, max(0, round(width * (total - free) / total)))
    return "[" + "#" * used + "-" * (width - used) + f"] {100 * free / total:.0f}% free"


def free_of(volume: str | None) -> int | None:
    if not volume:
        return None
    try:
        return shutil.disk_usage(volume).free
    except OSError:
        return None


def lines(*, volume: str | None, free_before: int | None, free_after: int | None,
          parts: dict[str, int], quarantined: bool = False, stayed: list[str] | None = None,
          undo: str | None = None, keep_days: int | None = None, lifetime: tuple[int, float | None] | None = None,
          ) -> list[str]:
    from yuma.platforms import volume_label

    out = []
    if volume and free_before is not None and free_after is not None:
        delta = free_after - free_before
        total = None
        try:
            total = shutil.disk_usage(volume).total
        except OSError:
            pass
        out.append(f"{volume_label(volume)} free  {hb(free_before)} -> {hb(free_after)}  "
                   f"({'+' if delta >= 0 else '-'}{hb(abs(delta))})"
                   + (f"  {free_bar(free_after, total)}" if total else ""))
    shown = {k: v for k, v in parts.items() if v}
    if shown:
        out.append(("moved " if quarantined else "freed ") + "  "
                   + " · ".join(f"{k} {hb(v)}" for k, v in sorted(shown.items(), key=lambda kv: -kv[1])))
    elif parts:
        out.append("freed   nothing")
    if stayed:
        out.append("stayed  " + " · ".join(stayed))
    if undo:
        out.append(f"undo    {undo}" + (f" (kept {keep_days} days; the space comes back once it is purged)"
                                         if quarantined and keep_days else ""))
    if lifetime and lifetime[0] > 0:
        since = f" since {datetime.fromtimestamp(lifetime[1]):%Y-%m-%d}" if lifetime[1] else ""
        out.append(f"so far  yuma has freed {hb(lifetime[0])}{since}")
    return out


def print_receipt(console, **kw) -> None:
    """Print the receipt under a rule. Never fails a run: the work is done by now."""
    try:
        if kw.get("lifetime") is None:
            from yuma.store import Store

            with Store() as st:
                kw["lifetime"] = st.lifetime_freed()
    except Exception:  # noqa: BLE001  history only
        kw["lifetime"] = None
    try:
        body = lines(**kw)
    except Exception:  # noqa: BLE001
        return
    if not body:
        return
    console.rule("[dim]receipt[/dim]", align="left", style="dim")
    for ln in body:
        console.print(ln, markup=False, highlight=False)
