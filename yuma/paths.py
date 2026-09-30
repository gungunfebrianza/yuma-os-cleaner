"""Where yuma keeps its own state, and the temp roots it watches."""
import os
from pathlib import Path


def state_dir() -> Path:
    d = Path(os.environ.get("LOCALAPPDATA", ".")) / "yuma"
    d.mkdir(parents=True, exist_ok=True)
    return d


def temp_roots() -> list[str]:
    """User and system temp folders, resolved and de-duplicated (TEMP and TMP are usually equal)."""
    seen, roots = set(), []
    for raw in (os.environ.get("TEMP"), os.environ.get("TMP"),
                os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp")):
        if not raw or not os.path.isdir(raw):
            continue
        real = os.path.realpath(raw)
        key = os.path.normcase(real)
        if key not in seen:
            seen.add(key)
            roots.append(real)
    return roots
