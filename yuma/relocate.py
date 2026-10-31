"""Point the folders that fill the system drive at another drive, through user environment variables.

  temp   TEMP and TMP           what tools and test runs write as scratch
  cargo  CARGO_TARGET_DIR       Rust build output (one shared target folder, which Cargo supports)
  npm    npm_config_cache       npm cache
  pip    PIP_CACHE_DIR          pip cache
  uv     UV_CACHE_DIR           uv cache
  yarn   YARN_CACHE_FOLDER      yarn cache

The variables go to HKCU\\Environment, so only programs started afterwards see them. Nothing is
moved: the old folders stay where they were until cleaned (`yuma clean`, `yuma caches`). The
first value of every variable changed is saved, and `yuma relocate --undo` puts it back.
"""
import json
import os
import shutil
import string
from dataclasses import dataclass

from yuma.paths import state_dir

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
    try:
        import ctypes

        result = ctypes.c_ulong()
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000,
                                                 ctypes.byref(result))
    except (AttributeError, OSError):
        pass


def saved_path():
    return state_dir() / "relocate.json"


def _saved() -> dict:
    try:
        return json.loads(saved_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def drive_of(path: str) -> str:
    return os.path.splitdrive(os.path.abspath(os.path.expandvars(path)))[0].upper() if path else ""


def _fixed(drive: str) -> bool:
    try:
        import ctypes

        return ctypes.windll.kernel32.GetDriveTypeW(drive + "\\") == 3  # DRIVE_FIXED
    except (AttributeError, OSError):
        return True


def default_base() -> str | None:
    """yuma-redirect on the fixed drive, other than the system drive, with the most free space.
    Only a suggestion: a USB disk can report as fixed, so --execute wants --to."""
    system = os.environ.get("SystemDrive", "C:").upper()
    best = None
    for letter in string.ascii_uppercase:
        d = f"{letter}:"
        if d == system or not os.path.isdir(d + "\\") or not _fixed(d):
            continue
        try:
            free = shutil.disk_usage(d + "\\").free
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
        return os.path.normcase(os.path.expandvars(self.current)) == os.path.normcase(self.target)


def plan(base: str, groups: list[str], reg: RegEnv) -> list[Change]:
    out = []
    for g in groups:
        names, sub = GROUPS[g]
        for var in names:
            cur = reg.get(var)
            out.append(Change(g, var, cur[0] if cur else os.environ.get(var, ""), os.path.join(base, sub)))
    return out


def apply(changes: list[Change], reg: RegEnv) -> list[Change]:
    """Write the variables, keeping the first original of each for undo. Returns what changed."""
    saved = _saved()
    applied = []
    for c in changes:
        if c.done:
            continue
        os.makedirs(c.target, exist_ok=True)
        if c.var not in saved:
            cur = reg.get(c.var)
            saved[c.var] = {"value": cur[0], "kind": cur[1]} if cur else None
        reg.set(c.var, c.target)
        applied.append(c)
    saved_path().write_text(json.dumps(saved, indent=1), encoding="utf-8")
    if applied:
        broadcast()
    return applied


def undo(reg: RegEnv) -> list[tuple[str, str]]:
    """Put back every saved original. Returns (variable, restored value or "(removed)")."""
    saved = _saved()
    done = []
    for var, orig in saved.items():
        if orig is None:
            reg.delete(var)
            done.append((var, "(removed)"))
        else:
            reg.set(var, orig["value"], orig["kind"])
            done.append((var, orig["value"]))
    try:
        saved_path().unlink()
    except OSError:
        pass
    if done:
        broadcast()
    return done
