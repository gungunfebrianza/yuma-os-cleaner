"""Claude Code integration: tidy a session's scratch when it ends, and show free space in the status line.

`yuma hooks claude --install` adds to ~/.claude/settings.json (the old file is kept as
settings.json.yuma.bak; a settings.json that does not parse is never touched):

  hooks.SessionEnd   `yuma hook session-end`: reads the hook's JSON on stdin (session_id), finds that
                     session's scratch folder in the temp folder and moves it to the quarantine
                     (`yuma restore` brings it back; `--mode delete` deletes instead). A session some
                     process still uses is left alone, as everywhere else in yuma.
  statusLine         with --statusline, and only when none is set: `python -m yuma.statusline`, one
                     short line ("disk 196.7 GB free, -2.1 GB/day") that never walks anything.

`--uninstall` removes exactly the entries yuma added (recognised by their command) and nothing else.
"""
import json
import os
import sys
from pathlib import Path

MARK = "yuma hook session-end"
STATUS_MARK = "yuma.statusline"
MODES = ("quarantine", "delete")


def settings_path() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(base) / "settings.json" if base else Path.home() / ".claude" / "settings.json"


def _python() -> str:
    exe = Path(sys.executable)
    if sys.platform == "win32" and exe.name.lower() == "python.exe":
        w = exe.with_name("pythonw.exe")  # no console window flashing at the end of every session
        if w.exists():
            exe = w
    return str(exe)


def hook_command(mode: str = "quarantine") -> str:
    return f'"{_python()}" -m {MARK} --mode {mode}'


def status_command() -> str:
    return f'"{sys.executable}" -m {STATUS_MARK}'


def _load(path: Path) -> dict:
    """The settings as they are. A file that does not parse is an error: no fallback to an old
    copy, which would then be written over the user's current (if broken) settings."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        data = json.loads(text) if text.strip() else {}
    except ValueError as e:
        raise ValueError(f"{path} is not valid JSON ({e}); fix it first, yuma does not touch it") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path} does not hold a JSON object")
    return data


def _save(path: Path, data: dict) -> None:
    """Keep the current file as settings.json.yuma.bak (yuma's own name: a .bak of yours is left
    alone), then replace it atomically."""
    from yuma.fsio import atomic_write_text

    if path.exists():
        atomic_write_text(path.with_name(path.name + ".yuma.bak"), path.read_text(encoding="utf-8"))
    atomic_write_text(path, json.dumps(data, indent=2) + "\n")


def _ours(entry: dict) -> bool:
    return any(MARK in str(h.get("command", "")) for h in entry.get("hooks", []) if isinstance(h, dict))


def state(path: Path | None = None) -> dict:
    path = path or settings_path()
    try:
        data = _load(path)
    except (ValueError, OSError, UnicodeDecodeError):
        return {"path": str(path), "readable": False, "hook": False, "statusline": None}
    ends = (data.get("hooks") or {}).get("SessionEnd") or []
    sl = data.get("statusLine")
    return {"path": str(path), "readable": True,
            "hook": any(_ours(e) for e in ends if isinstance(e, dict)),
            "statusline": ("yuma" if isinstance(sl, dict) and STATUS_MARK in str(sl.get("command", ""))
                           else ("other" if sl else None))}


def install(*, mode: str = "quarantine", statusline: bool = False, path: Path | None = None) -> list[str]:
    """Add the hook (and the status line). Returns what changed, for the user to read."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {', '.join(MODES)}")
    path = path or settings_path()
    data = _load(path)
    changed = []
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{path}: 'hooks' is not an object; not touching it")
    ends = hooks.setdefault("SessionEnd", [])
    if not isinstance(ends, list):
        raise ValueError(f"{path}: 'hooks.SessionEnd' is not a list; not touching it")
    ends[:] = [e for e in ends if not (isinstance(e, dict) and _ours(e))]
    ends.append({"hooks": [{"type": "command", "command": hook_command(mode), "timeout": 120}]})
    changed.append(f"hooks.SessionEnd: {hook_command(mode)}")
    if statusline:
        sl = data.get("statusLine")
        if sl and not (isinstance(sl, dict) and STATUS_MARK in str(sl.get("command", ""))):
            changed.append("statusLine: left as it is (one is already set; add `python -m yuma.statusline` to it "
                           "yourself)")
        else:
            data["statusLine"] = {"type": "command", "command": status_command()}
            changed.append(f"statusLine: {status_command()}")
    path.parent.mkdir(parents=True, exist_ok=True)
    _save(path, data)
    return changed


def uninstall(path: Path | None = None) -> list[str]:
    path = path or settings_path()
    if not path.exists():
        return []
    data = _load(path)
    changed = []
    hooks = data.get("hooks")
    if isinstance(hooks, dict) and isinstance(hooks.get("SessionEnd"), list):
        before = len(hooks["SessionEnd"])
        hooks["SessionEnd"] = [e for e in hooks["SessionEnd"] if not (isinstance(e, dict) and _ours(e))]
        if len(hooks["SessionEnd"]) != before:
            changed.append("hooks.SessionEnd: yuma's entry removed")
        if not hooks["SessionEnd"]:
            del hooks["SessionEnd"]
        if not hooks:
            del data["hooks"]
    sl = data.get("statusLine")
    if isinstance(sl, dict) and STATUS_MARK in str(sl.get("command", "")):
        del data["statusLine"]
        changed.append("statusLine: removed")
    if changed:
        _save(path, data)
    return changed


def find_session(session_id: str, root: str | None = None) -> str | None:
    """The scratch folder <temp>/claude/<project>/<session_id>, whatever the project."""
    from yuma import scratch

    root = root or scratch.scratch_root()
    if not root or not scratch.SESSION_RE.match(session_id or ""):
        return None  # Claude Code session ids are UUIDs; anything else ("C:", "..") is not one
    try:
        with os.scandir(root) as it:
            projects = [e.path for e in it if e.is_dir(follow_symlinks=False)]
    except OSError:
        return None
    for p in projects:
        cand = os.path.join(p, session_id)
        if os.path.isdir(cand) and not os.path.islink(cand):
            return cand
    return None


def other_users_of(session_id: str) -> list[str]:
    """Processes outside this hook's own ancestry that name the session on their command line
    (`claude --resume <id>` in another terminal): the session still runs there. The ancestors are
    left out, since the instance that is ending is one of them."""
    import psutil

    mine: set[int] = set()
    try:
        p = psutil.Process()
        while p is not None:
            mine.add(p.pid)
            p = p.parent()
    except psutil.Error:
        pass
    found = []
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            if proc.info["pid"] in mine:
                continue
            if any(session_id in (a or "") for a in proc.info["cmdline"] or []):
                found.append(f"{proc.info['name']}({proc.info['pid']})")
        except psutil.Error:
            continue
    return found


def session_end(payload: dict, mode: str = "quarantine") -> dict:
    """What `yuma hook session-end` does with the hook's input. It never purges the quarantine
    (that follows keep_days elsewhere, from your policy), so ending a session cannot take away
    anyone's way back."""
    from yuma import scratch
    from yuma.live import folder_stats, processes

    sid = str(payload.get("session_id") or "")
    path = find_session(sid)
    if path is None:
        return {"ok": True, "action": "none", "reason": "no scratch folder for this session"}
    fs = folder_stats(path, depth=2, keep_newest=32)
    sess = scratch.Session(os.path.basename(os.path.dirname(path)), path, fs.bytes, fs.files, fs.newest,
                           fs.newest_files, fs.parts)
    scratch.mark_live([sess], processes())
    elsewhere = other_users_of(sid)
    if sess.live or elsewhere:
        who = sess.users[:3] or elsewhere[:3]
        return {"ok": True, "action": "kept", "reason": "in use by " + ", ".join(who), "bytes": fs.bytes}
    from yuma.audit import AuditLogger
    from yuma.cleaner import clean_target
    from yuma.quarantine import Quarantine
    from yuma.store import Store

    q = Quarantine() if mode == "quarantine" else None
    res = clean_target(scratch.target_for([sess]), min_age_days=0, dry_run=False, audit_logger=AuditLogger(),
                       quarantine=q)
    scratch.remove_emptied([sess])
    try:
        with Store() as st:
            if q is not None and res.bytes_freed:
                st.record_action("quarantine", f"session-end hook quarantined session {sid[:8]}", target=q.run_id,
                                 reversible=True, undo_data={"run_id": q.run_id}, bytes_quarantined=res.bytes_freed)
            elif res.bytes_freed:
                st.record_action("scratch", f"session-end hook deleted session {sid[:8]}", target=sid,
                                 bytes_freed=res.bytes_freed)
    except Exception:  # noqa: BLE001  history only
        pass
    return {"ok": True, "action": mode, "bytes": res.bytes_freed, "files": res.deleted,
            "locked": res.skipped_locked, "quarantine_run": q.run_id if q else None}


def read_payload(stream=None, timeout_s: float = 5.0) -> dict:
    """The hook's JSON from stdin. Claude Code writes it and closes stdin; anywhere stdin stays
    open the read gives up after timeout_s instead of hanging the session's exit."""
    import threading

    stream = stream or sys.stdin
    box: list[str] = []

    def read() -> None:
        try:
            if stream is not None and not stream.isatty():
                box.append(stream.read())
        except (OSError, ValueError):
            pass

    t = threading.Thread(target=read, daemon=True)
    t.start()
    t.join(timeout_s)
    raw = box[0] if box else ""
    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        data = {}
    return data if isinstance(data, dict) else {}
