"""Point the folders that fill the system drive at another drive, through user environment variables.

  temp   TEMP and TMP           what tools and test runs write as scratch
  cargo  CARGO_TARGET_DIR       Rust build output (one shared target folder, which Cargo supports)
  npm    npm_config_cache       npm cache
  pip    PIP_CACHE_DIR          pip cache
  uv     UV_CACHE_DIR           uv cache
  yarn   YARN_CACHE_FOLDER      yarn cache

The variables go to HKCU\\Environment, so only programs started afterwards see them. Nothing is
moved: the old folders stay where they were until cleaned (`yuma clean`, `yuma caches`). The
first value of every variable changed is saved atomically before mutating the registry, and
`yuma relocate --undo` puts it back.
"""
import os
import shutil
from dataclasses import dataclass

from yuma._win32 import DRIVE_FIXED, broadcast_environment, drive_type
from yuma.fsio import load_json_state, save_json_state
from yuma.paths import state_dir
from yuma.platforms import logical_drives

GROUPS: dict[str, tuple[list[str], str]] = {
    "temp": (["TEMP", "TMP"], "temp"),
    "cargo": (["CARGO_TARGET_DIR"], "cargo-target"),
    "npm": (["npm_config_cache"], "npm-cache"),
    "pip": (["PIP_CACHE_DIR"], "pip-cache"),
    "uv": (["UV_CACHE_DIR"], "uv-cache"),
    "yarn": (["YARN_CACHE_FOLDER"], "yarn-cache"),
}
REG_SZ, REG_EXPAND_SZ = 1, 2


class RegEnv:
    """HKCU\\Environment. Tests swap in a dict-backed fake with the same three methods."""

    def get(self, name: str) -> tuple[str, int] | None:
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
                value, kind = winreg.QueryValueEx(k, name)
                return str(value), kind
        except FileNotFoundError:
            return None

    def set(self, name: str, value: str, kind: int = REG_EXPAND_SZ) -> None:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, name, 0, kind, value)

    def delete(self, name: str) -> None:
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        except FileNotFoundError:
            pass


def broadcast() -> None:
    """Tell Explorer and others that the environment changed, so new windows get it."""
    broadcast_environment()


def saved_path():
    return state_dir() / "relocate.json"


def _saved() -> dict:
    """The original values. A corrupt file is an error, not {}: read as empty, the next apply would
    record the already-relocated values as the originals and the real ones would be lost."""
    return load_json_state(saved_path())


def _save_atomic(data: dict) -> None:
    save_json_state(saved_path(), data)


def drive_of(path: str) -> str:
    return os.path.splitdrive(os.path.abspath(os.path.expandvars(path)))[0].upper() if path else ""


def _fixed(drive: str) -> bool:
    try:
        return drive_type(drive + "\\") == DRIVE_FIXED
    except OSError:
        return True


def default_base() -> str | None:
    """yuma-redirect on the fixed drive, other than the system drive, with the most free space.
    Only a suggestion: a USB disk can report as fixed, so --execute wants --to."""
    system = os.environ.get("SystemDrive", "C:").upper()
    best = None
    for root in logical_drives(fixed_only=True):
        d = root.rstrip("\\").upper()
        if d == system or not _fixed(d):
            continue
        try:
            free = shutil.disk_usage(root).free
        except OSError:
            continue
        if best is None or free > best[1]:
            best = (d, free)
    return best and best[0] + "\\yuma-redirect"


@dataclass
class Change:
    group: str
    var: str
    current: str  # what programs see now ("" = unset)
    target: str

    @property
    def done(self) -> bool:
        if not self.current:
            return False
        cur = os.path.normcase(os.path.normpath(os.path.expandvars(self.current)))
        tgt = os.path.normcase(os.path.normpath(self.target))
        return cur == tgt


def plan(base: str, groups: list[str], reg: RegEnv) -> list[Change]:
    out = []
    for g in groups:
        names, sub = GROUPS[g]
        for var in names:
            cur = reg.get(var)
            out.append(Change(g, var, cur[0] if cur else os.environ.get(var, ""), os.path.join(base, sub)))
    return out


def apply(changes: list[Change], reg: RegEnv) -> list[Change]:
    """Write-ahead save of original values, then mutate HKCU\\Environment. Returns what changed."""
    from yuma.cleaner import check_sandbox
    from yuma.fsio import state_lock

    with state_lock("relocate"):
        saved = _saved()
        todo = [c for c in changes if not c.done]
        if not todo:
            return []
        for c in todo:
            if not os.path.isabs(c.target):
                raise ValueError(f"relocate target must be an absolute path: {c.target!r}")
            check_sandbox(c.target)
            os.makedirs(c.target, exist_ok=True)
            if c.var not in saved:
                cur = reg.get(c.var)
                saved[c.var] = {"value": cur[0], "kind": cur[1]} if cur else None
        # Persist originals atomically BEFORE touching the registry so a mid-loop error never loses undo.
        _save_atomic(saved)
        applied = []
        for c in todo:
            reg.set(c.var, c.target)
            applied.append(c)
        if applied:
            broadcast()
        return applied


def undo(reg: RegEnv) -> list[tuple[str, str]]:
    """Put back every saved original. Returns (variable, restored value or "(removed)")."""
    from yuma.fsio import state_lock

    with state_lock("relocate"):
        saved = _saved()
        done = []
        for var, orig in saved.items():
            if orig is None:
                reg.delete(var)
                done.append((var, "(removed)"))
            else:
                reg.set(var, orig["value"], orig["kind"])
                done.append((var, orig["value"]))
        p = saved_path()
        for target in (p, p.with_name(p.name + ".bak")):
            try:
                target.unlink()
            except OSError:
                pass
        if done:
            broadcast()
        return done
