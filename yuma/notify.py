"""Desktop notifications without extra dependencies: a Windows toast via PowerShell, a macOS
Notification Center banner via osascript, notify-send on Linux. Best effort: failure never
breaks a run.

A notification that names a quarantine run ("Undo: yuma restore 20261224-153012-ab12cd") gets a
Restore button where the system has one: on Windows a toast action that opens
yuma://restore/<run> (registered for the user by `yuma watch --install`, handled by `yuma url`),
on Linux a notify-send action, waited for by a small detached process. macOS banners shown by a
script cannot carry buttons, so there the command stays in the text.
"""
import os
import re
import subprocess
import sys

RESTORE_RE = re.compile(r"yuma restore ([0-9]{8}-[0-9]{6}-[0-9a-f]{4,12})\b")
URL_SCHEME = "yuma"


def restore_run_in(body: str) -> str | None:
    m = RESTORE_RE.search(body or "")
    return m.group(1) if m else None

_PS = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$x = New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$t = $x.GetElementsByTagName('text')
$t.Item(0).AppendChild($x.CreateTextNode($env:YUMA_TITLE)) | Out-Null
$t.Item(1).AppendChild($x.CreateTextNode($env:YUMA_BODY)) | Out-Null
if ($env:YUMA_ACTION_URL) {
  $acts = $x.CreateElement('actions')
  $a = $x.CreateElement('action')
  $a.SetAttribute('content', $env:YUMA_ACTION_LABEL)
  $a.SetAttribute('activationType', 'protocol')
  $a.SetAttribute('arguments', $env:YUMA_ACTION_URL)
  $acts.AppendChild($a) | Out-Null
  $x.DocumentElement.AppendChild($acts) | Out-Null
}
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($x))
"""


_OSASCRIPT = ["-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
              "-e", "end run"]


def _clip(text: str, limit: int) -> str:
    """Truncate cleanly at a word boundary instead of slicing mid-word."""
    text = " ".join(str(text).split())
    if len(text) <= limit:
        return text
    cut = text[: max(1, limit - 1)].rsplit(" ", 1)[0]
    if len(cut) < limit // 2:
        cut = text[: max(1, limit - 1)]
    return cut.rstrip(" ,;:") + "…"


def mac_notification(title: str, body: str) -> bool:
    """Notification Center banner. Title and body go in as arguments, never into the script text."""
    try:
        r = subprocess.run(["osascript", *_OSASCRIPT, _clip(title, 100), _clip(body, 250)],
                           capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def linux_notification(title: str, body: str) -> bool:
    """notify-send (libnotify). Title and body are arguments, never shell or markup input.
    With a quarantine run in the body, a detached helper shows it with a Restore action and waits
    for the click (so the watch tick does not)."""
    run = restore_run_in(body)
    if run:
        try:
            subprocess.Popen([sys.executable, "-m", "yuma.notify", "--linux-action", run, _clip(title, 100),
                              _clip(body, 250)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
            return True
        except OSError:
            pass
    try:
        r = subprocess.run(["notify-send", "--app-name=yuma", "--", _clip(title, 100), _clip(body, 250)],
                           capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def toast(title: str, body: str) -> bool:
    if sys.platform == "darwin":
        return mac_notification(title, body)
    if sys.platform.startswith("linux"):
        return linux_notification(title, body)
    if sys.platform != "win32":
        return False
    run = restore_run_in(body)
    action = {"YUMA_ACTION_LABEL": "Restore", "YUMA_ACTION_URL": f"{URL_SCHEME}://restore/{run}"} if run else {}
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
            env=dict(os.environ, YUMA_TITLE=_clip(title, 100), YUMA_BODY=_clip(body, 250), **action),
            capture_output=True, stdin=subprocess.DEVNULL, timeout=20, creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def toast_many(items: list[tuple[str, str]], sender=toast) -> bool:
    """Coalesce multiple notifications from a single tick into one toast to avoid alert storms."""
    if not items:
        return False
    if len(items) == 1:
        return bool(sender(items[0][0], items[0][1]))
    if all("cleaned" in t.lower() for t, _b in items):
        title = f"yuma: {len(items)} cleanups completed"
    else:
        title = f"yuma: {len(items)} alerts"
    body = " | ".join(b for _t, b in items)
    return bool(sender(title, _clip(body, 250)))


# --- the yuma:// link (Windows) and the Linux action helper ------------------------------------

def parse_url(url: str) -> tuple[str, str] | None:
    """yuma://restore/<run> -> ("restore", run). Anything else -> None (nothing else is handled)."""
    m = re.fullmatch(r"yuma://restore/([0-9]{8}-[0-9]{6}-[0-9a-f]{4,12})/?", (url or "").strip().strip('"'))
    return ("restore", m.group(1)) if m else None


def register_url_handler(python: str) -> tuple[bool, str]:
    """HKCU\\Software\\Classes\\yuma: lets a toast button open yuma://restore/<run>. Per user, no admin."""
    if sys.platform != "win32":
        return False, "only Windows needs a registered link handler"
    try:
        import winreg

        base = r"Software\Classes\yuma"
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "URL:yuma")
            winreg.SetValueEx(k, "URL Protocol", 0, winreg.REG_SZ, "")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base + r"\shell\open\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, f'"{python}" -m yuma url "%1"')
    except OSError as e:
        return False, str(e)
    return True, "yuma:// links open `yuma url`"


def unregister_url_handler() -> None:
    if sys.platform != "win32":
        return
    try:
        import winreg

        for sub in (r"Software\Classes\yuma\shell\open\command", r"Software\Classes\yuma\shell\open",
                    r"Software\Classes\yuma\shell", r"Software\Classes\yuma"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass
    except ImportError:
        pass


def _linux_action(run: str, title: str, body: str) -> int:
    """Runs detached: show the notification with a Restore action, restore if it is clicked."""
    try:
        r = subprocess.run(["notify-send", "--app-name=yuma", "--wait", "--action=restore=Restore", "--",
                            title, body], capture_output=True, text=True, timeout=3600, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return 1
    if r.returncode != 0:  # an old notify-send without --action: show it plainly
        subprocess.run(["notify-send", "--app-name=yuma", "--", title, body], capture_output=True, timeout=20,
                       stdin=subprocess.DEVNULL)
        return 0
    if r.stdout.strip() == "restore":
        subprocess.run([sys.executable, "-m", "yuma", "url", f"{URL_SCHEME}://restore/{run}"],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=3600)
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--linux-action" and RESTORE_RE.search(f"yuma restore {sys.argv[2]}"):
        raise SystemExit(_linux_action(sys.argv[2], sys.argv[3], sys.argv[4]))
    raise SystemExit(2)
