"""Atomic file writes and cross-platform non-blocking single-instance file locks."""
import os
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
        # Ensure directory entry rename is durable on POSIX
        if os.name != "nt":
            try:
                dfd = os.open(str(target.parent), os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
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
            # Check actual file size via SEEK_END so we only seed 1 byte once instead of growing forever
            fh.seek(0, os.SEEK_END)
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

    def acquire_wait(self, timeout_s: float = 10.0, poll_s: float = 0.05) -> bool:
        """Retry non-blocking acquire() until acquired or `timeout_s` elapses."""
        import time

        deadline = time.monotonic() + max(0.0, timeout_s)
        while True:
            if self.acquire():
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(min(poll_s, max(0.01, deadline - time.monotonic())))

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, *_exc) -> None:
        self.release()


class CorruptStateError(RuntimeError):
    """A state file yuma depends on (e.g. the original values `relocate --undo` restores) does not
    parse, and neither does its backup. Reading it as empty would make the next write forget what
    it held, so yuma stops instead."""


def state_lock(name: str = "state") -> ProcessLock:
    """Return a ProcessLock under state_dir() for cross-process coordination."""
    from yuma.paths import state_dir

    return ProcessLock(state_dir() / f"{name}.lock")


def load_json_state(path: Path | str, default=None):
    """Parsed JSON at path. Missing file: `default` (a fresh {} when None). Unreadable or corrupt:
    its .bak copy (written by save_json_state) if that parses, else CorruptStateError."""
    import json

    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {} if default is None else default
    except (UnicodeDecodeError, OSError):
        text = None
    if text is not None:
        try:
            return json.loads(text)
        except ValueError:
            pass
    bak = target.with_name(target.name + ".bak")
    try:
        return json.loads(bak.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        raise CorruptStateError(f"{target} is corrupt and has no usable backup; fix or move it away "
                                f"(yuma will not overwrite it)") from None


def save_json_state(path: Path | str, data) -> None:
    """Atomic write; the previous version, if it parses, is kept as <name>.bak first."""
    import json

    target = Path(path)
    try:
        old = target.read_text(encoding="utf-8")
        json.loads(old)
    except (OSError, ValueError):
        old = None
    if old is not None:
        atomic_write_text(target.with_name(target.name + ".bak"), old)
    atomic_write_text(target, json.dumps(data, indent=1))
