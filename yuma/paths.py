"""Where yuma keeps its own state, the temp roots it watches, and the test sandbox guard."""
import os
from pathlib import Path

from yuma.platforms import IS_LINUX, IS_WINDOWS

SANDBOX_ENV = "YUMA_TEST_SANDBOX"


class OutsideSandbox(RuntimeError):
    """A destructive step aimed outside YUMA_TEST_SANDBOX."""


def check_sandbox(path: str) -> None:
    """Safety net for tests: with YUMA_TEST_SANDBOX set, yuma refuses to walk, delete or run a
    tool anywhere outside that folder. Unset (normal use) it does nothing. tests/conftest.py sets
    it for every test: a fixture that forgets to redirect one temp variable then fails loudly
    instead of cleaning the real temp folder."""
    box = os.environ.get(SANDBOX_ENV)
    if not box:
        return
    real = os.path.normcase(os.path.realpath(path))
    root = os.path.normcase(os.path.realpath(box)).rstrip("\\/")
    if real != root and not real.startswith(root + os.sep):
        raise OutsideSandbox(f"refusing to touch {path}: outside the test sandbox {box}")


def app_dir() -> Path:
    """yuma's own folder: %LOCALAPPDATA%\\yuma on Windows, ~/Library/Application Support/yuma
    on macOS, $XDG_DATA_HOME/yuma (~/.local/share/yuma) on Linux. Not created here.
    LOCALAPPDATA, when set, wins everywhere (only Windows sets it, so elsewhere it only moves
    yuma's state when someone asks, e.g. the tests)."""
    local = os.environ.get("LOCALAPPDATA")
    if IS_WINDOWS or local:
        base = Path(local) if local else (Path.home() / "AppData" / "Local")
        return base / "yuma"
    if IS_LINUX:
        xdg = os.environ.get("XDG_DATA_HOME")
        return (Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "share") / "yuma"
    return Path.home() / "Library" / "Application Support" / "yuma"


def state_dir() -> Path:
    d = app_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _system_temp() -> str | None:
    """The machine-wide temp folder: %WINDIR%\\Temp. None on macOS, where yuma leaves the
    shared /private/tmp to the system's own daily cleanup."""
    if IS_WINDOWS:
        return os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp")
    return None


def linux_tmpdir() -> str:
    """$TMPDIR, else /tmp: the temp folder every Linux program falls back to."""
    return os.environ.get("TMPDIR") or "/tmp"


def expand_path(pattern: str) -> str:
    """%VAR% / $VAR / ~ expansion for target paths. On Linux an unset $TMPDIR means /tmp,
    as for every other program there."""
    if IS_LINUX and ("$TMPDIR" in pattern or "${TMPDIR}" in pattern) and not os.environ.get("TMPDIR"):
        pattern = pattern.replace("${TMPDIR}", "/tmp").replace("$TMPDIR", "/tmp")
    return os.path.expanduser(os.path.expandvars(pattern))


def _temp_candidates() -> list[str | None]:
    if IS_WINDOWS:
        return [os.environ.get("TEMP"), os.environ.get("TMP"), _system_temp()]
    if IS_LINUX:
        return [linux_tmpdir()]
    return [os.environ.get("TMPDIR")]  # per-user, under /var/folders


def temp_roots() -> list[str]:
    """User and system temp folders, resolved and de-duplicated (TEMP and TMP are usually equal)."""
    seen, roots = set(), []
    for raw in _temp_candidates():
        if not raw or not os.path.isdir(raw):
            continue
        real = os.path.realpath(raw)
        key = os.path.normcase(real)
        if key not in seen:
            seen.add(key)
            roots.append(real)
    return roots
