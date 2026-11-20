"""Desktop notifications without extra dependencies: a Windows toast via PowerShell, a macOS
Notification Center banner via osascript. Best effort: failure never breaks a run."""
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


def mac_notification(title: str, body: str) -> bool:
    """Notification Center banner. Title and body go in as arguments, never into the script text."""
    try:
        r = subprocess.run(["osascript", *_OSASCRIPT, title[:100], body[:250]], capture_output=True, timeout=20,
                           stdin=subprocess.DEVNULL)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def toast(title: str, body: str) -> bool:
    if sys.platform == "darwin":
        return mac_notification(title, body)
    if sys.platform != "win32":
        return False
    import os

    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS],
            env=dict(os.environ, YUMA_TITLE=title[:100], YUMA_BODY=body[:250]),
            capture_output=True, timeout=20, creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
