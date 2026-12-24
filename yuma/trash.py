"""The Trash / Recycle Bin: its size, and emptying it the way the system does.

  Windows  SHQueryRecycleBinW / SHEmptyRecycleBinW, every drive's Recycle Bin at once
  macOS    Finder empties it (`tell application "Finder" to empty trash`; macOS asks once whether
           the terminal may control Finder). ~/.Trash is readable only with Full Disk Access, so
           its size is shown when it can be read and called unknown otherwise.
  Linux    the freedesktop.org Trash: $XDG_DATA_HOME/Trash (~/.local/share/Trash), files/ and
           info/, removed through the cleaner like any other target (links are never followed)

Files in the Trash were already deleted by someone; emptying it is the step that frees the space.
"""
import os
import subprocess
from dataclasses import dataclass

from yuma.platforms import IS_LINUX, IS_MAC, IS_WINDOWS


@dataclass
class TrashInfo:
    where: str
    bytes: int | None  # None: cannot be read (macOS without Full Disk Access)
    items: int | None
    note: str = ""


def linux_trash_dirs() -> list[str]:
    base = os.environ.get("XDG_DATA_HOME")
    base = base if base and os.path.isabs(base) else os.path.expanduser("~/.local/share")
    root = os.path.join(base, "Trash")
    return [os.path.join(root, "files"), os.path.join(root, "info")]


def _win_query() -> tuple[int, int] | None:
    from yuma._win32 import recycle_bin_query

    try:
        return recycle_bin_query()
    except OSError:
        return None


def info() -> TrashInfo:
    from yuma.cleaner import tree_stats

    if IS_WINDOWS:
        got = _win_query()
        return TrashInfo("Recycle Bin (all drives)", got[0] if got else None, got[1] if got else None)
    if IS_MAC:
        path = os.path.expanduser("~/.Trash")
        try:
            items = len(os.listdir(path))
        except PermissionError:
            return TrashInfo(path, None, None, "size unknown: the terminal needs Full Disk Access to read ~/.Trash")
        except OSError:
            return TrashInfo(path, 0, 0)
        return TrashInfo(path, tree_stats(path)[0], items)
    files, _info = linux_trash_dirs()
    if not os.path.isdir(files):
        return TrashInfo(files, 0, 0)
    try:
        items = len(os.listdir(files))
    except OSError:
        items = None
    return TrashInfo(os.path.dirname(files), tree_stats(files)[0], items)


def empty(audit=None) -> tuple[bool, str, int]:
    """Empty it. (ok, detail, bytes freed as far as known: Windows and Linux measure, macOS reports
    the change in free space)."""
    import shutil

    from yuma.paths import check_sandbox

    if IS_WINDOWS:
        from yuma._win32 import E_UNEXPECTED, recycle_bin_empty

        before = _win_query()
        try:
            hr = recycle_bin_empty()
        except OSError as e:
            return False, str(e), 0
        # S_OK, or E_UNEXPECTED (0x8000FFFF) when it was already empty
        if hr not in (0, E_UNEXPECTED):
            return False, f"SHEmptyRecycleBinW failed: 0x{hr & 0xFFFFFFFF:08X}", 0
        after = _win_query()
        return True, "emptied", max(0, (before[0] if before else 0) - (after[0] if after else 0))
    if IS_MAC:
        before = shutil.disk_usage("/").free
        try:
            r = subprocess.run(["osascript", "-e", 'tell application "Finder" to empty trash'],
                               capture_output=True, text=True, timeout=600, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as e:
            return False, str(e), 0
        if r.returncode != 0:
            msg = (r.stderr or r.stdout).strip()
            if "-1743" in msg:
                msg = ("macOS did not allow the terminal to control Finder: System Settings > Privacy & Security > "
                       "Automation")
            return False, msg or f"osascript exit {r.returncode}", 0
        return True, ("emptied by Finder (freed = the change in free space meanwhile, an estimate: other "
                      "programs writing at the same time move it)"), max(0, shutil.disk_usage("/").free - before)
    if not IS_LINUX:
        return False, "no Trash on this system", 0
    from yuma.cleaner import clean_target
    from yuma.targets import Target

    dirs = [d for d in linux_trash_dirs() if os.path.isdir(d)]
    if not dirs:
        return True, "already empty", 0
    for d in dirs:
        check_sandbox(d)
    res = clean_target(Target("trash", dirs, "Trash", literal=True, default_excludes=False, own_only=True),
                       min_age_days=0, dry_run=False, audit_logger=audit, prune_empty=True)
    detail = f"{res.deleted:,} file(s)" + (f", {res.skipped_locked} in use" if res.skipped_locked else "")
    return res.error_count == 0, detail, res.bytes_freed
