"""Remember what idle temp folders measured, so `status` and the rescue plan skip re-walking them.

A temp folder full of finished test output can hold 100k files; `status` used to walk every one
of them on every call. A folder's modified time changes whenever an entry inside it is added,
removed or renamed, so if no folder anywhere in the tree changed (same inode, same mtime), its
file list is the same as last time. Kept per top-level temp folder:

    every sub-folder (relative path, inode, mtime_ns, ctime_ns), total bytes, files, newest mtime,
    newest files

A lookup re-checks each remembered sub-folder with one lstat (a few hundred instead of 100k
files) and answers only when all still match. ctime is compared too: on macOS and Linux it moves
with every change and, unlike mtime, cannot be set back by anyone. (Windows has no change time,
st_ctime is when the folder was created, so there a folder whose mtime someone set back after
adding a file would pass; the TTL below still bounds how long.) What it cannot see is a file that grew or was
rewritten in place without any entry changing, so only folders that were already idle when
measured (nothing written for IDLE_S) are remembered, answers expire after TTL_S, and nothing
that deletes trusts this: every clean walks and checks each file itself. It is an estimate for
reports and plans, and they say how many folders came from it.
"""
import gzip
import json
import os
import time
from pathlib import Path

from yuma.live import FolderStats

CACHE_FILE = "folder_cache.json.gz"
TTL_S = 6 * 3600  # an answer older than this is measured again whatever the folders say
IDLE_S = 3600  # only folders with nothing written for this long are remembered
DIRS_MAX = 4000  # a folder with more sub-folders than this is cheaper to walk than to check
TOTAL_DIRS_MAX = 400_000  # bounds the file (about 60 bytes per sub-folder, gzipped far less)
VERSION = 4


def enabled() -> bool:
    return os.environ.get("YUMA_FOLDER_CACHE", "1").lower() not in ("0", "off", "false", "no")


class FolderCache:
    def __init__(self, path: Path | None = None, *, now: float | None = None, ttl_s: float = TTL_S):
        if path is None:
            from yuma.paths import state_dir

            path = state_dir() / CACHE_FILE
        self.path = Path(path)
        self.now = now if now is not None else time.time()
        self.ttl_s = ttl_s
        self.entries: dict[str, dict] = self._load()
        self.fresh: dict[str, dict] = {}  # what this run measured or confirmed, saved by save()
        self.hits = 0
        self.misses = 0

    def _load(self) -> dict[str, dict]:
        try:
            with gzip.open(self.path, "rt", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError, EOFError):
            return {}
        if not isinstance(data, dict) or data.get("v") != VERSION or not isinstance(data.get("folders"), dict):
            return {}
        return data["folders"]

    def lookup(self, path: str) -> FolderStats | None:
        e = self.entries.get(path)
        if not isinstance(e, dict) or not (0 <= self.now - e.get("at", 0) <= self.ttl_s):
            self.misses += 1
            return None
        try:
            for rel, ino, mtime_ns, ctime_ns in e["dirs"]:
                st = os.lstat(os.path.join(path, rel) if rel else path)
                # Windows' folder walk does not fill st_ino, so 0 means "not compared"
                if (st.st_mtime_ns != mtime_ns or st.st_ctime_ns != ctime_ns
                        or (ino and st.st_ino and st.st_ino != ino)):
                    self.misses += 1
                    return None
            fs = FolderStats(bytes=int(e["b"]), files=int(e["f"]), newest=float(e["n"]),
                             newest_files=[os.path.join(path, r) for r in e["nf"]])
        except (OSError, KeyError, TypeError, ValueError):
            self.misses += 1
            return None
        self.hits += 1
        self.fresh[path] = e
        return fs

    def store(self, path: str, fs: FolderStats, dirs: list[tuple[str, int, int, int]]) -> None:
        """Remember a measurement made with live.folder_stats(dirs_out=dirs). Unreadable folders
        are never cached so an Access Denied 0 B walk cannot mask hidden space."""
        if fs.unreadable or fs.unreadable_dirs or fs.newest > self.now - IDLE_S or not dirs or len(dirs) > DIRS_MAX:
            return
        cut = len(path) + 1
        rels = [[d[cut:] if d != path else "", ino, mt, ct] for d, ino, mt, ct in dirs]
        self.fresh[path] = {"at": self.now, "b": fs.bytes, "f": fs.files, "n": fs.newest,
                            "nf": [p[cut:] for p in fs.newest_files if p.startswith(path)], "dirs": rels}

    def save(self) -> None:
        """Write what this run measured or confirmed; folders not seen this time are dropped."""
        from yuma.fsio import state_lock

        keep, total = {}, 0
        for k, v in sorted(self.fresh.items(), key=lambda kv: -kv[1]["at"]):
            total += len(v["dirs"])
            if total > TOTAL_DIRS_MAX:
                break
            keep[k] = v
        tmp = self.path.with_name(self.path.name + f".{os.getpid()}.tmp")
        try:
            with state_lock("folder_cache"):
                with gzip.open(tmp, "wt", encoding="utf-8", compresslevel=1) as fh:
                    json.dump({"v": VERSION, "folders": keep}, fh, separators=(",", ":"))
                os.replace(tmp, self.path)
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
