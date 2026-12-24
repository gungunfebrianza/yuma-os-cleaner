"""Old installers in the Downloads folder, and the ones whose app is already installed.

Downloads fills with .dmg, .pkg, .msi, .exe and .deb files that did their job months ago. yuma
lists the top-level ones older than a cutoff by kind, and marks an installer whose app is already
installed ("Slack-4.41.dmg: Slack.app installed"), which is the one you can drop without a second
thought. Archives (.zip, .7z...) are only listed when asked for: a zip in Downloads is as often
someone's documents as an installer. Removal goes to the quarantine by default (undo-able).
"""
import os
import re
import stat as statmod
import subprocess
import time
from dataclasses import dataclass, field

from yuma.platforms import IS_LINUX, IS_MAC, IS_WINDOWS

KINDS = {
    "installer": (".dmg", ".pkg", ".mpkg", ".msi", ".msix", ".msixbundle", ".appx", ".exe", ".deb", ".rpm",
                  ".appimage", ".flatpakref", ".snap"),
    "image": (".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".qcow2"),
    "archive": (".zip", ".7z", ".rar", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".zst", ".tbz2", ".txz"),
}
DEFAULT_KINDS = ("installer", "image")
_NOISE = re.compile(r"(setup|installer|install|x64|x86|amd64|arm64|aarch64|universal|darwin|macos|mac|osx|win32|"
                    r"win64|windows|linux|intel|apple|silicon|stable|release|latest|full|offline|online)", re.I)


@dataclass
class Download:
    path: str
    name: str
    kind: str
    bytes: int
    mtime: float
    is_dir: bool = False
    installed: str = ""  # the installed app it matches, when one does
    newest_files: list[str] = field(default_factory=list, repr=False)
    users: list[str] = field(default_factory=list)


def downloads_dir() -> str:
    if IS_LINUX:
        try:
            r = subprocess.run(["xdg-user-dir", "DOWNLOAD"], capture_output=True, text=True, timeout=5,
                               stdin=subprocess.DEVNULL)
            p = r.stdout.strip()
            if r.returncode == 0 and p and os.path.isdir(p) and os.path.realpath(p) != os.path.realpath(
                    os.path.expanduser("~")):
                return p
        except (OSError, subprocess.SubprocessError):
            pass
    if IS_WINDOWS:
        return os.path.join(os.environ.get("USERPROFILE", os.path.expanduser("~")), "Downloads")
    return os.path.expanduser("~/Downloads")


def kind_of(name: str) -> str | None:
    low = name.lower()
    if low.endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")):
        return "archive"
    ext = os.path.splitext(low)[1]
    for kind, exts in KINDS.items():
        if ext in exts:
            return kind
    return None


def norm(name: str) -> str:
    """Comparable product name: "Google Chrome.app" and "googlechrome.dmg" both become "googlechrome"."""
    base = name
    for _ in range(2):  # Foo.tar.gz, Foo.app
        base = os.path.splitext(base)[0] if "." in base else base
    return re.sub(r"[^a-z0-9]", "", base.lower())


def product_key(file_name: str) -> str:
    """The leading product part of an installer name: "Slack-4.41.105-macOS.dmg" -> "slack",
    "VSCodeUserSetup-x64-1.96.2.exe" -> "vscodeuser"."""
    stem = file_name
    for _ in range(2):
        stem = os.path.splitext(stem)[0]
    stem = _NOISE.sub(" ", stem)
    words = re.split(r"[\s_\-.()\[\]]+", stem)
    out = []
    for w in words:
        if not w:
            continue
        if re.match(r"^v?\d", w):  # a version number ends the product name
            break
        out.append(w)
    return re.sub(r"[^a-z0-9]", "", "".join(out).lower())


def installed_apps() -> dict[str, str]:
    """norm(name) -> display name of what is installed: .app bundles on macOS, the Uninstall keys
    on Windows, dpkg/rpm packages on Linux."""
    found: dict[str, str] = {}
    if IS_MAC:
        for base in ("/Applications", os.path.expanduser("~/Applications"), "/Applications/Utilities"):
            try:
                with os.scandir(base) as it:
                    for e in it:
                        if e.name.endswith(".app"):
                            found.setdefault(norm(e.name), e.name)
            except OSError:
                pass
    elif IS_WINDOWS:
        try:
            import winreg
        except ImportError:
            return found
        keys = [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")]
        for hive, path in keys:
            try:
                root = winreg.OpenKey(hive, path)
            except OSError:
                continue
            with root:
                for i in range(4096):
                    try:
                        sub = winreg.EnumKey(root, i)
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(root, sub) as k:
                            name = winreg.QueryValueEx(k, "DisplayName")[0]
                    except OSError:
                        continue
                    if isinstance(name, str) and name.strip():
                        found.setdefault(norm(name), name.strip())
    elif IS_LINUX:
        for args in (["dpkg-query", "-W", "-f=${Package}\n"], ["rpm", "-qa", "--qf", "%{NAME}\n"]):
            try:
                r = subprocess.run(args, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError):
                continue
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    if line.strip():
                        found.setdefault(norm(line.strip()), line.strip())
    return found


def match_installed(file_name: str, apps: dict[str, str]) -> str:
    """The installed app an installer belongs to, or "". The app's name must start the file's
    product part (or the other way round) and be at least 4 characters, so "go" never matches."""
    key = product_key(file_name)
    if len(key) < 3:
        return ""
    if key in apps:
        return apps[key]
    best = ""
    for k, name in apps.items():
        if len(k) >= 4 and (key.startswith(k) or k.startswith(key)) and len(k) > len(norm(best)):
            best = name
    return best


def scan(folder: str | None = None, *, min_age_days: float = 30, kinds=DEFAULT_KINDS, now: float | None = None,
         apps: dict[str, str] | None = None) -> list[Download]:
    """Top-level entries of the Downloads folder of the chosen kinds, older than min_age_days.
    A .app bundle (macOS) counts as an installer; links are skipped."""
    from yuma.live import folder_stats

    folder = folder or downloads_dir()
    now = now if now is not None else time.time()
    cutoff = now - min_age_days * 86400
    apps = installed_apps() if apps is None else apps
    out: list[Download] = []
    try:
        it = os.scandir(folder)
    except OSError:
        return out
    with it:
        for e in it:
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if statmod.S_ISLNK(st.st_mode):
                continue
            is_dir = statmod.S_ISDIR(st.st_mode)
            kind = "installer" if (is_dir and e.name.endswith(".app")) else (None if is_dir else kind_of(e.name))
            if kind is None or kind not in kinds:
                continue
            if is_dir:
                fs = folder_stats(e.path, depth=1, keep_newest=8, track_parts=False)
                size, mtime, newest = fs.bytes, fs.newest, fs.newest_files
            else:
                from yuma.cleaner import disk_size

                size, mtime, newest = disk_size(e.path, st), st.st_mtime, [e.path]
            if mtime > cutoff:
                continue
            out.append(Download(e.path, e.name, kind, size, mtime, is_dir,
                                match_installed(e.name, apps) if kind == "installer" else "", newest))
    return sorted(out, key=lambda d: (not d.installed, -d.bytes))
