"""Atomic file writes and cross-platform non-blocking single-instance file locks."""
import os
import sys
import tempfile
from pathlib import Path


def atomic_write_text(path: Path | str, text: str, encoding: str = "utf-8") -> None:
    """Write `text` to a unique temp file in `path`'s folder, fsync it, and atomically replace `path`.
    Safe under concurrent writers (no shared `.tmp` filename collisions)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding=encoding, dir=str(target.parent),
            prefix=f".{target.name}.", suffix=".tmp", delete=False,
        ) as fh:
            tmp_path = fh.name
            fh.write(text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class ProcessLock:
    """Non-blocking OS-enforced file lock (released automatically by the kernel if a process dies)."""

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self._fh = None
        self._mode = "none"
        self.acquired = False

    def acquire(self) -> bool:
        if self.acquired:
            return True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self.path, "a+b")
        try:
            fh.seek(0)
            if fh.tell() == 0:
                fh.write(b"\x00")
                fh.flush()
            fh.seek(0)
            if os.name == "nt":
                try:
                    import msvcrt

                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    self._mode = "msvcrt"
                except ImportError:
                    fh.close()
                    fd = os.open(str(self.path) + ".excl", os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                    os.close(fd)
                    self._fh = None
                    self._mode = "excl"
                    self.acquired = True
                    return True
            else:
                try:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._mode = "fcntl"
                except ImportError:
                    fh.close()
                    fd = os.open(str(self.path) + ".excl", os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                    os.close(fd)
                    self._fh = None
                    self._mode = "excl"
                    self.acquired = True
                    return True
            self._fh = fh
            self.acquired = True
            return True
        except OSError:
            try:
                fh.close()
            except OSError:
                pass
            return False

    def release(self) -> None:
        if not self.acquired:
            return
        fh = self._fh
        mode = self._mode
        self._fh = None
        self._mode = "none"
        self.acquired = False
        if mode == "excl":
            try:
                os.unlink(str(self.path) + ".excl")
            except OSError:
                pass
            return
        if fh is None:
            return
        try:
            fh.seek(0)
            if mode == "msvcrt":
                import msvcrt

                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            elif mode == "fcntl":
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except (OSError, ImportError):
            pass
        finally:
            try:
                fh.close()
            except OSError:
                pass

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, *_exc) -> None:
        self.release()
