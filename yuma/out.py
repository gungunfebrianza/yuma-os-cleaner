"""How a command reports: tables for people, one line (--brief) or one JSON object (--json) for
scripts and agents.

main() calls setup() once. --json / --brief may appear anywhere on the command line, or come from
YUMA_OUTPUT=json|brief. In those modes the rich console goes quiet and each command ends with
done(), which prints the single summary line or the JSON object. When stdout is not a terminal
(a pipe, an agent's shell) tables get a wide fixed width instead of wrapping at 80 columns.

A confirmation needs someone to answer it. Without a console on stdin (NUL, a closed stdin) a
command that would ask stops at once with exit code 2 and says to pass --yes.
"""
import json
import os
import re
import stat
import sys
import threading
import time
import weakref

import typer

MODES = ("human", "brief", "json")
WIDE = 200
EXIT_NEEDS_YES = 2
PROGRESS_DELAY_S = 5.0  # first stderr milestone on a non-TTY slow step
PROGRESS_INTERVAL_S = 15.0  # repeat interval while a non-TTY step keeps running

# commands that end with done(); the flags are ignored (with a note) elsewhere
SUPPORTED = {"scan", "clean", "scratch", "caches", "hibernate", "stats", "purge", "forecast", "status",
             "rescue", "stale", "builds", "recent", "relocate", "pagefile", "restore", "mem", "events",
             "digest", "why", "reap", "health", "locked", "doctor", "snapshot", "policy", "sweep",
             "pause", "resume", "history", "undo", "optimize", "report", "home", "space", "trash", "downloads",
             "projects", "budget", "diff", "dupes", "hooks", "app"}

class _NullStatus:
    """What console.status() gives while the console is quiet: a spinner nobody sees."""

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def update(self, *_a, **_k) -> None:
        pass


_RICH_TAG = re.compile(
    r"\[/\]|\[/?(?:bold|dim|italic|underline|strike|reverse|blink|red|green|yellow|blue|cyan|magenta|white|black|"
    r"bright_\w+)(?:\s+(?:bold|dim|italic|underline|strike|reverse|blink|red|green|yellow|blue|cyan|magenta|white|"
    r"black|bright_\w+))*\]"
)


def _strip_markup(text: str) -> str:
    return _RICH_TAG.sub("", text)


def _progress_enabled() -> bool:
    return os.environ.get("YUMA_PROGRESS", "1").lower() not in ("0", "off", "false", "no")


class _NonTtyStatus:
    """Periodic flushed stderr progress for long operations when stdout is not a TTY (pipes,
    logs, agent shells). Fast steps finish before delay_s and emit nothing."""

    def __init__(self, message: str, *, delay_s: float | None = None, interval_s: float | None = None,
                 stream=None) -> None:
        self._message = _strip_markup(str(message))
        self._delay_s = PROGRESS_DELAY_S if delay_s is None else float(delay_s)
        self._interval_s = PROGRESS_INTERVAL_S if interval_s is None else float(interval_s)
        self._stream = stream
        self._lock = threading.Lock()
        self._started = 0.0
        self._emitted = False
        self._closed = False
        self._timer: threading.Timer | None = None

    def _emit_locked(self) -> None:
        stream = self._stream if self._stream is not None else sys.stderr
        elapsed = max(0.0, time.monotonic() - self._started)
        try:
            print(f"yuma: {self._message} ({elapsed:.0f}s)", file=stream, flush=True)
            self._emitted = True
        except OSError:
            pass

    def _schedule_locked(self, wait_s: float) -> None:
        if self._closed:
            return
        t = threading.Timer(wait_s, self._tick)
        t.daemon = True
        self._timer = t
        t.start()

    def _tick(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._emit_locked()
            self._schedule_locked(self._interval_s)

    def __enter__(self):
        with self._lock:
            self._started = time.monotonic()
            self._closed = False
            self._schedule_locked(self._delay_s)
        return self

    def __exit__(self, *_exc):
        with self._lock:
            self._closed = True
            t, self._timer = self._timer, None
        if t is not None:
            t.cancel()
        return False

    def update(self, status=None, *_a, **_k) -> None:
        if status is None:
            return
        with self._lock:
            msg = _strip_markup(str(status))
            if msg == self._message:
                return
            self._message = msg
            # Once the step has already proven slow, announce phase transitions right away.
            if self._emitted and not self._closed:
                self._emit_locked()


class LazyConsole:
    """A rich Console made on first real use. --brief and --json runs (the console is quiet) and
    shell completion never import rich: about a fifth of yuma's start-up time. Attributes set
    before then (quiet, width, no_color) are applied when it is made."""

    def __init__(self, **kwargs) -> None:
        object.__setattr__(self, "_real", None)
        object.__setattr__(self, "_pending", dict(kwargs))

    def _get(self):
        real = object.__getattribute__(self, "_real")
        if real is None:
            from rich.console import Console

            pending = object.__getattribute__(self, "_pending")
            real = Console()
            for k, v in pending.items():
                setattr(real, k, v)
            object.__setattr__(self, "_real", real)
        return real

    def _quiet_unmade(self) -> bool:
        return object.__getattribute__(self, "_real") is None and object.__getattribute__(self, "_pending").get("quiet")

    def __getattr__(self, name: str):
        pending = object.__getattribute__(self, "_pending")
        if object.__getattribute__(self, "_real") is None:
            if name in pending:
                return pending[name]
            if name == "quiet":
                return False
        return getattr(self._get(), name)

    def __setattr__(self, name: str, value) -> None:
        real = object.__getattribute__(self, "_real")
        if real is None:
            object.__getattribute__(self, "_pending")[name] = value
        else:
            setattr(real, name, value)

    def print(self, *args, **kwargs) -> None:
        if not self._quiet_unmade():
            self._get().print(*args, **kwargs)

    def rule(self, *args, **kwargs) -> None:
        if not self._quiet_unmade():
            self._get().rule(*args, **kwargs)

    def status(self, *args, **kwargs):
        if self.quiet:
            return _NullStatus()
        if not sys.stdout.isatty() and _progress_enabled():
            msg = args[0] if args else kwargs.get("status", "Working...")
            return _NonTtyStatus(str(msg))
        return self._get().status(*args, **kwargs)


def Table(*args, **kwargs):  # noqa: N802 - stands in for rich.table.Table
    """rich.table.Table, imported when a table is first made (machine-mode runs never make one)."""
    from rich.table import Table as _Table

    return _Table(*args, **kwargs)


def escape(text: str) -> str:
    from rich.markup import escape as _escape

    return _escape(text)


_mode = "human"
_base = "human"  # what setup() chose; begin() goes back to it at the start of every command
_consoles: "weakref.WeakSet" = weakref.WeakSet()


def register(*consoles) -> None:
    for c in consoles:
        _consoles.add(c)


def begin() -> None:
    """Typer callback: each invocation starts from the mode of the command line (tests invoke the
    app many times in one process, and scan --json switches the mode for its own run only)."""
    set_mode(_base)


def mode() -> str:
    return _mode


def is_json() -> bool:
    return _mode == "json"


def machine() -> bool:
    """brief or json: the console is quiet and done() prints the result."""
    return _mode != "human"


def set_mode(m: str) -> None:
    global _mode
    _mode = m
    for c in _consoles:
        c.quiet = m != "human"


def setup(argv: list[str], consoles: list) -> list[str]:
    """Pick the mode, size the consoles, and return argv without the global flags."""
    global _base
    register(*consoles)
    if os.environ.get("NO_COLOR"):
        for c in consoles:
            c.no_color = True
    if not sys.stdout.isatty() and "COLUMNS" not in os.environ:
        for c in consoles:
            c.width = WIDE
    command = next((a for a in argv[1:] if not a.startswith("-")), "") or "home"  # bare `yuma` is home
    wanted = os.environ.get("YUMA_OUTPUT", "").lower()
    rest = [argv[0]]
    passthrough = False
    for a in argv[1:]:
        passthrough = passthrough or a == "--"  # `yuma run -- cmd --json`: the flag is the command's
        # startup keeps its own --json
        if a in ("--json", "--brief") and command != "startup" and not passthrough:
            wanted = a[2:]
            continue
        rest.append(a)
    if wanted in ("json", "brief"):
        if command in SUPPORTED:
            _base = wanted
            set_mode(wanted)
        elif command:
            print(f"yuma {command}: --{wanted} is not supported here, showing the normal output", file=sys.stderr)
    return rest


def done(summary: str, **data) -> None:
    """End of a command: the one-line summary (--brief) or everything as JSON (--json)."""
    if _mode == "json":
        print(json.dumps({"ok": True, "summary": summary, **data}, default=str, separators=(",", ":")))
    elif _mode == "brief":
        print(summary)


def fail(message: str, code: int = 1) -> None:
    """Report an error in the current mode and stop."""
    if _mode == "json":
        print(json.dumps({"ok": False, "error": message}, separators=(",", ":")))
    elif _mode == "brief":
        print(f"error: {message}", file=sys.stderr)
    else:
        first = next(iter(_consoles), None)
        if first is not None:
            first.print(f"[red]{message}[/red]")
        else:
            print(message, file=sys.stderr)
    raise typer.Exit(code)


def can_prompt() -> bool:
    """True when a confirmation can get an answer. An in-memory or piped stdin may hold one
    (`echo y | yuma ...`, tests); a character device that is not a console is NUL."""
    if sys.stdin is None or sys.stdin.closed:
        return False
    try:
        fd = sys.stdin.fileno()
    except (AttributeError, ValueError, OSError):
        return True
    try:
        if not stat.S_ISCHR(os.fstat(fd).st_mode):
            return True
    except OSError:
        return False
    if sys.platform != "win32":
        return os.isatty(fd)
    import msvcrt
    from yuma._win32 import is_console_handle

    try:
        handle = msvcrt.get_osfhandle(fd)
    except OSError:
        return False
    return is_console_handle(handle)


def require_yes(yes: bool, what: str) -> None:
    """Call before any slow preview: stop now when nobody can answer the prompt that follows."""
    if not yes and (machine() or not can_prompt()):
        fail(f"needs --yes to {what} (no one can answer a prompt here)", EXIT_NEEDS_YES)


def parse_pick(raw: str, n: int) -> list[int]:
    """1-based choices from what someone typed: "all" or nothing = every one, "0"/"none" = none,
    otherwise numbers and ranges ("1,3", "2-4", "1 3 5"). ValueError on anything out of range."""
    raw = (raw or "").strip().lower()
    if raw in ("", "all", "a", "*"):
        return list(range(1, n + 1))
    if raw in ("0", "none", "n", "-"):
        return []
    picked: list[int] = []
    for tok in raw.replace(",", " ").split():
        lo, sep, hi = tok.partition("-")
        try:
            a = int(lo)
            b = int(hi) if sep else a
        except ValueError:
            raise ValueError(f"not a number or range: {tok!r}") from None
        if a > b:
            a, b = b, a
        if a < 1 or b > n:
            raise ValueError(f"{tok}: choose between 1 and {n}")
        picked.extend(i for i in range(a, b + 1) if i not in picked)
    return sorted(picked)


def confirm(question: str, yes: bool = False) -> bool:
    if yes:
        return True
    try:
        return typer.confirm(question)
    except typer.Abort:
        fail("needs --yes (no answer on stdin)", EXIT_NEEDS_YES)
    return False
