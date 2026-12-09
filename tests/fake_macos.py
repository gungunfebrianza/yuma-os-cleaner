"""Run yuma as if on macOS, from a Windows or Linux machine: a smoke test for import-time and dispatch
problems (a top-level `import winreg`, a sys.platform check in the wrong place). It cannot test
macOS behaviour itself; CI on a Mac does that.

Usage: YUMA_TEST_SANDBOX=<dir> TMPDIR=<dir>/tmp python tests/fake_macos.py <yuma args...>
       YUMA_FAKE_MACOS=1 pytest     (the whole suite, see conftest.py)

Dangerous without the sandbox: on a fake Mac, yuma's temp folder is TMPDIR (Git Bash points it
at the real %TEMP%) and nothing looks "in use" (there is no lsof on Windows). So the runner
refuses to start unless YUMA_TEST_SANDBOX is set and TMPDIR is inside it; yuma itself then
refuses to touch anything outside the sandbox.
"""
import ctypes
import os
import sys

# Load the stdlib and third-party pieces first, while they still see the real platform.
import importlib

_PRELOAD = ["glob", "http.server", "json", "pathlib", "plistlib", "shutil", "sqlite3", "subprocess", "threading",
            "urllib.request",  # imports _scproxy when it thinks it is on a Mac
            "psutil", "rich.console", "typer"]
if sys.platform == "win32":  # rich checks sys.platform when it imports these; from Linux they do not exist
    _PRELOAD += ["rich._win32_console", "rich._windows"]
for _name in _PRELOAD:
    importlib.import_module(_name)


def require_sandbox() -> None:
    box, tmpdir = os.environ.get("YUMA_TEST_SANDBOX"), os.environ.get("TMPDIR")
    if not box or not tmpdir:
        sys.exit("fake_macos: set YUMA_TEST_SANDBOX to a throwaway folder and TMPDIR to a folder inside it")
    root = os.path.normcase(os.path.realpath(box)).rstrip("\\/")
    real = os.path.normcase(os.path.realpath(tmpdir))
    if real != root and not real.startswith(root + os.sep):
        sys.exit(f"fake_macos: TMPDIR {tmpdir} is outside YUMA_TEST_SANDBOX {box}")


def activate() -> None:
    """Make this process look like macOS to yuma. Call before importing yuma."""
    sys.platform = "darwin"
    for name in ("winreg", "msvcrt", "win32api", "win32con", "win32com", "win32com.client", "pythoncom",
                 "pywintypes"):
        sys.modules[name] = None  # import raises ImportError, as on a Mac
    if hasattr(ctypes, "windll"):
        del ctypes.windll
    if not hasattr(os, "getuid"):  # Windows: no uid at all. Linux keeps its real ones.
        os.geteuid = lambda: 501  # not root: yuma.admin.is_admin() is False
        os.getuid = lambda: 0  # matches st_uid of every file on Windows (pytest's tmp_path checks it)


if __name__ == "__main__":
    require_sandbox()
    activate()
    import pkgutil

    import yuma

    for m in pkgutil.iter_modules(yuma.__path__):
        __import__(f"yuma.{m.name}")
    from yuma import cli

    sys.argv = ["yuma", *sys.argv[1:]]
    cli.main()
