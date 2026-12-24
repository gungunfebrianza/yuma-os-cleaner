"""`python -m yuma.statusline`: one short line about free space, for Claude Code's status line.

It runs every few seconds, so it imports nothing heavy (no typer, rich or psutil) and walks
nothing: free space of the temp drive, the trend yuma already recorded (yuma status, yuma watch),
and what the last `yuma status` said a rescue would free.

    disk 196.7 GB free, -2.1 GB/day · 10.5 GB reclaimable (yuma rescue)
"""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time


def _hb(n: float) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def _db() -> str:
    """paths.app_dir() without importing it (LOCALAPPDATA, when set, wins on every system)."""
    local = os.environ.get("LOCALAPPDATA")
    if sys.platform == "win32" or local:
        base = os.path.join(local or os.path.expanduser("~/AppData/Local"), "yuma")
    elif sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support/yuma")
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        base = os.path.join(xdg if xdg and os.path.isabs(xdg) else os.path.expanduser("~/.local/share"), "yuma")
    return os.path.join(base, "yuma.db")


def line(now: float | None = None) -> str:
    now = now if now is not None else time.time()
    tmp = tempfile.gettempdir()
    try:
        du = shutil.disk_usage(tmp)
    except OSError:
        return "disk ?"
    out = f"disk {_hb(du.free)} free"
    db = _db()
    if not os.path.exists(db):
        return out
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=0.5)
        try:
            rows = dict(con.execute("SELECT key, value FROM meta WHERE key LIKE 'free_history:%' "
                                    "OR key = 'last_status'").fetchall())
        finally:
            con.close()
    except sqlite3.Error:
        return out
    pts = []
    for k, v in rows.items():
        if k.startswith("free_history:"):
            try:
                p = json.loads(v)
            except ValueError:
                continue
            if isinstance(p, list) and p and isinstance(p[-1], list) and p[-1][2] == du.total:
                pts = [x for x in p if now - x[0] <= 3 * 86400]
                break
    if len(pts) >= 2 and pts[-1][0] - pts[0][0] >= 3600:
        per_day = (pts[-1][1] - pts[0][1]) / (pts[-1][0] - pts[0][0]) * 86400
        if abs(per_day) >= 100 * 1024**2:
            out += f", {'+' if per_day >= 0 else '-'}{_hb(abs(per_day))}/day"
    try:
        last = json.loads(rows.get("last_status") or "null")
    except ValueError:
        last = None
    if isinstance(last, dict) and 0 <= now - last.get("ts", 0) <= 6 * 3600 and last.get("rescue_bytes", 0) >= 1024**3:
        out += f" · {_hb(last['rescue_bytes'])} reclaimable (yuma rescue)"
    return out


def main() -> None:
    # Claude Code sends the session as JSON on stdin; nothing in it is needed, and reading it could
    # block forever where stdin stays open, so it is left unread.
    print(line())


if __name__ == "__main__":
    main()
