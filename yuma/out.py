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
import stat
import sys
import weakref

import typer
from rich.console import Console

MODES = ("human", "brief", "json")
WIDE = 200
EXIT_NEEDS_YES = 2

# commands that end with done(); the flags are ignored (with a note) elsewhere
SUPPORTED = {"scan", "clean", "scratch", "caches", "hibernate", "stats", "purge", "forecast", "status",
             "rescue", "stale", "builds", "recent", "relocate", "pagefile", "restore", "mem", "events",
             "digest", "why", "reap", "health", "locked", "doctor", "snapshot", "policy", "sweep",
             "pause", "resume", "history", "undo", "optimize", "report"}

_mode = "human"
_base = "human"  # what setup() chose; begin() goes back to it at the start of every command
_consoles: "weakref.WeakSet[Console]" = weakref.WeakSet()


def register(*consoles: Console) -> None:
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


def setup(argv: list[str], consoles: list[Console]) -> list[str]:
    """Pick the mode, size the consoles, and return argv without the global flags."""
    global _base
    register(*consoles)
    if os.environ.get("NO_COLOR"):
        for c in consoles:
            c.no_color = True
    if not sys.stdout.isatty() and "COLUMNS" not in os.environ:
        for c in consoles:
            c.width = WIDE
    command = next((a for a in argv[1:] if not a.startswith("-")), "")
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


def confirm(question: str, yes: bool = False) -> bool:
    if yes:
        return True
    try:
        return typer.confirm(question)
    except typer.Abort:
        fail("needs --yes (no answer on stdin)", EXIT_NEEDS_YES)
    return False
