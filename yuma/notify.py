"""Desktop notifications without extra dependencies: a Windows toast via PowerShell, a macOS
Notification Center banner via osascript, notify-send on Linux. Best effort: failure never
breaks a run."""
import subprocess
import sys

_PS = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
$t.Item(0).AppendChild($x.CreateTextNode($env:YUMA_TITLE)) | Out-Null
$t.Item(1).AppendChild($x.CreateTextNode($env:YUMA_BODY)) | Out-Null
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
    """notify-send (libnotify). Title and body are arguments, never shell or markup input."""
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
    import os

    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
            env=dict(os.environ, YUMA_TITLE=_clip(title, 100), YUMA_BODY=_clip(body, 250)),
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
