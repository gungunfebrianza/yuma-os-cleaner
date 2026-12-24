"""yuma as an app with an icon, found by the system's app search.

`yuma app install` puts a launcher where each system's search looks:

  macOS    ~/Applications/Yuma.app: Spotlight, Launchpad and the Dock find it. A minimal bundle (an
           Info.plist, the icon, and a shell script that runs this Python with `-m yuma app open`),
           registered with Launch Services so it shows up at once.
  Windows  a Start menu shortcut, %APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Yuma.lnk (with
           --desktop also one on the desktop), running pythonw so no console window opens.
  Linux    ~/.local/share/applications/yuma.desktop plus the icon in the hicolor theme: GNOME
           Activities, KDE's launcher and others list it.

Opening it runs `yuma app open`: if the dashboard (`yuma serve`) is already running it is shown in
the browser, otherwise it is started in the background first, with --idle-exit so it stops by
itself half an hour after the last page closes. `yuma app uninstall` removes exactly what install
put there. Nothing here needs admin rights: every file goes into the user's own folders.
"""
import os
import plistlib
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from yuma.platforms import IS_LINUX, IS_MAC, IS_WINDOWS

APP_NAME = "Yuma"
BUNDLE_ID = "local.yuma.app"
PORT = 8766
PORTS = range(8766, 8771)  # the first that is free or already yuma
IDLE_EXIT_MIN = 30
ASSETS = Path(__file__).resolve().parent / "assets"
LSREGISTER = ("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/"
              "Support/lsregister")


def python_exe(gui: bool = True) -> str:
    """This interpreter; on Windows its pythonw twin when gui (no console window)."""
    exe = Path(sys.executable)
    if IS_WINDOWS and gui and exe.name.lower() == "python.exe" and exe.with_name("pythonw.exe").exists():
        return str(exe.with_name("pythonw.exe"))
    return str(exe)


# --- where each system keeps it ---------------------------------------------------------------------

def mac_app_path() -> Path:
    return Path.home() / "Applications" / f"{APP_NAME}.app"


def windows_start_menu_lnk() -> Path:
    base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    return base / "Microsoft" / "Windows" / "Start Menu" / "Programs" / f"{APP_NAME}.lnk"


def windows_desktop_lnk() -> Path:
    return Path(os.environ.get("USERPROFILE") or Path.home()) / "Desktop" / f"{APP_NAME}.lnk"


def _xdg_data() -> Path:
    x = os.environ.get("XDG_DATA_HOME")
    return Path(x) if x and os.path.isabs(x) else Path.home() / ".local" / "share"


def linux_desktop_file() -> Path:
    return _xdg_data() / "applications" / "yuma.desktop"


def linux_icon_file() -> Path:
    return _xdg_data() / "icons" / "hicolor" / "512x512" / "apps" / "yuma.png"


def installed_paths() -> list[Path]:
    if IS_MAC:
        return [mac_app_path()]
    if IS_WINDOWS:
        return [windows_start_menu_lnk(), windows_desktop_lnk()]
    return [linux_desktop_file(), linux_icon_file()]


def is_installed() -> bool:
    return any(p.exists() for p in installed_paths()[:1])


# --- install / uninstall ----------------------------------------------------------------------------

def _open_args(allow_changes: bool) -> list[str]:
    return ["-m", "yuma", "app", "open"] + (["--allow-changes"] if allow_changes else [])


def _sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def install_mac(allow_changes: bool = False) -> list[str]:
    app = mac_app_path()
    if app.exists():
        shutil.rmtree(app)
    macos, res = app / "Contents" / "MacOS", app / "Contents" / "Resources"
    macos.mkdir(parents=True)
    res.mkdir(parents=True)
    shutil.copyfile(ASSETS / "yuma.icns", res / "yuma.icns")
    from yuma import __version__ as version

    with open(app / "Contents" / "Info.plist", "wb") as fh:
        plistlib.dump({
            "CFBundleName": APP_NAME, "CFBundleDisplayName": APP_NAME, "CFBundleIdentifier": BUNDLE_ID,
            "CFBundleExecutable": "yuma-launch", "CFBundleIconFile": "yuma.icns", "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": version, "CFBundleVersion": version, "LSMinimumSystemVersion": "11.0",
            "CFBundleInfoDictionaryVersion": "6.0", "NSHighResolutionCapable": True,
            "LSApplicationCategoryType": "public.app-category.utilities",
            "NSHumanReadableCopyright": "yuma: safe temp cleaner and disk rescue",
        }, fh)
    script = macos / "yuma-launch"
    args = " ".join(_sh_quote(a) for a in [python_exe(), *_open_args(allow_changes)])
    script.write_text(f"#!/bin/sh\n# Opens the yuma dashboard (written by `yuma app install`).\nexec {args}\n",
                      encoding="utf-8")
    script.chmod(0o755)
    done = [f"{app} (Spotlight, Launchpad)"]
    if os.path.exists(LSREGISTER):
        subprocess.run([LSREGISTER, "-f", str(app)], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    subprocess.run(["mdimport", str(app)], capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    return done


def _ps_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _windows_shortcut(lnk: Path, icon: Path, allow_changes: bool) -> None:
    """A .lnk through WScript.Shell (built into Windows): pythonw -m yuma app open, with the icon."""
    lnk.parent.mkdir(parents=True, exist_ok=True)
    args = " ".join(_open_args(allow_changes))
    ps = (f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut({_ps_quote(str(lnk))});"
          f"$s.TargetPath={_ps_quote(python_exe())};$s.Arguments={_ps_quote(args)};"
          f"$s.IconLocation={_ps_quote(str(icon) + ',0')};"
          f"$s.WorkingDirectory={_ps_quote(str(Path.home()))};"
          f"$s.Description={_ps_quote('yuma: free space, trend and cleanups')};$s.Save()")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], capture_output=True,
                       text=True, timeout=60, stdin=subprocess.DEVNULL, creationflags=0x08000000)
    if r.returncode != 0 or not lnk.exists():
        raise OSError(f"could not create {lnk}: {(r.stderr or r.stdout).strip()}")


def install_windows(allow_changes: bool = False, desktop: bool = False) -> list[str]:
    from yuma.paths import state_dir

    icon = state_dir() / "yuma.ico"  # a stable path: the shortcut keeps pointing at it
    shutil.copyfile(ASSETS / "yuma.ico", icon)
    done = []
    _windows_shortcut(windows_start_menu_lnk(), icon, allow_changes)
    done.append(f"{windows_start_menu_lnk()} (Start menu search)")
    if desktop:
        _windows_shortcut(windows_desktop_lnk(), icon, allow_changes)
        done.append(str(windows_desktop_lnk()))
    return done


def _desktop_exec(args: list[str]) -> str:
    """Quote an argv for a .desktop Exec= line (Desktop Entry Specification)."""
    out = []
    for a in args:
        if any(c in a for c in ' \t\n"\'\\><~|&;$*?#()`'):
            a = '"' + a.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$") + '"'
        out.append(a.replace("%", "%%"))
    return " ".join(out)


def install_linux(allow_changes: bool = False) -> list[str]:
    icon, desk = linux_icon_file(), linux_desktop_file()
    icon.parent.mkdir(parents=True, exist_ok=True)
    desk.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ASSETS / "yuma.png", icon)
    desk.write_text("\n".join([
        "[Desktop Entry]", "Type=Application", "Version=1.0", f"Name={APP_NAME}",
        "GenericName=Disk cleaner", "Comment=Free space, trend and safe cleanups",
        f"Exec={_desktop_exec([python_exe(), *_open_args(allow_changes)])}",
        "Icon=yuma", "Terminal=false", "Categories=System;Utility;Monitor;",
        "Keywords=disk;space;clean;temp;cache;yuma;", "StartupNotify=false", ""]), encoding="utf-8")
    desk.chmod(0o755)
    for tool in (["update-desktop-database", str(desk.parent)], ["gtk-update-icon-cache", "-q", "-t",
                                                                  str(_xdg_data() / "icons" / "hicolor")]):
        if shutil.which(tool[0]):
            subprocess.run(tool, capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
    return [f"{desk} (app launcher search)", str(icon)]


def install(*, allow_changes: bool = False, desktop: bool = False) -> list[str]:
    if IS_MAC:
        return install_mac(allow_changes)
    if IS_WINDOWS:
        return install_windows(allow_changes, desktop)
    if IS_LINUX:
        return install_linux(allow_changes)
    raise OSError("no app launcher for this system")


def uninstall() -> list[str]:
    removed = []
    for p in installed_paths():
        try:
            if p.is_dir() and not p.is_symlink():
                if p.suffix == ".app" and (p / "Contents" / "MacOS" / "yuma-launch").exists():
                    if os.path.exists(LSREGISTER):
                        subprocess.run([LSREGISTER, "-u", str(p)], capture_output=True, timeout=30,
                                       stdin=subprocess.DEVNULL)
                    shutil.rmtree(p)
                    removed.append(str(p))
            elif p.exists():
                p.unlink()
                removed.append(str(p))
        except OSError:
            continue
    return removed


# --- open ---------------------------------------------------------------------------------------

def _probe(port: int, timeout: float = 1.0) -> str:
    """"yuma" when a yuma dashboard answers on the port, "free" when nothing does, "other" otherwise."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=timeout) as r:
            return "yuma" if r.status == 200 and r.read(16).strip() == b"ok" and r.headers.get("Server", "").startswith(
                "yuma") else "other"
    except urllib.error.HTTPError:
        return "other"
    except (OSError, ValueError):
        import socket

        with socket.socket() as s:
            s.settimeout(timeout)
            return "free" if s.connect_ex(("127.0.0.1", port)) != 0 else "other"


def open_dashboard(*, allow_changes: bool = False, browser: bool = True, wait_s: float = 15.0) -> str:
    """Show the dashboard, starting `yuma serve` in the background first when none is running.
    Returns its URL."""
    from yuma.paths import app_dir

    port = None
    for p in PORTS:
        state = _probe(p)
        if state == "yuma":
            port = p
            break
        if state == "free" and port is None:
            port = -p  # free: start one here unless a running yuma turns up on a later port
    if port is None:
        raise OSError(f"ports {PORTS.start}-{PORTS.stop - 1} are all taken by other programs")
    if port < 0:
        port = -port
        logs = app_dir() / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        cmd = [python_exe(), "-m", "yuma", "serve", "--port", str(port), "--idle-exit", str(IDLE_EXIT_MIN)]
        if allow_changes:
            cmd.append("--allow-changes")
        kw: dict = {"stdin": subprocess.DEVNULL, "cwd": str(Path.home())}
        if IS_WINDOWS:
            kw["creationflags"] = 0x08000000 | 0x00000200  # CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
        else:
            kw["start_new_session"] = True
        with open(logs / "app.log", "ab") as log:
            subprocess.Popen(cmd, stdout=log, stderr=log, **kw)
        deadline = time.monotonic() + wait_s
        while _probe(port, 0.5) != "yuma":
            if time.monotonic() > deadline:
                raise OSError(f"the dashboard did not start on port {port}; see {logs / 'app.log'}")
            time.sleep(0.2)
    url = f"http://localhost:{port}/"
    if browser:
        from yuma.platforms import open_in_default_app

        open_in_default_app(url)
    return url
