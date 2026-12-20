"""Startup apps: find everything that runs by itself at sign-in or boot, explain it, and flip it.

Sources scanned: Run/RunOnce keys (64 and 32 bit, user and machine), Startup folders, scheduled tasks
with logon/boot triggers, auto-start services, packaged (MSIX) startup tasks, and persistence spots that
are shown but never toggled (Winlogon, IFEO debuggers, AppInit, Active Setup).

Turning an item off is always reversible and never deletes anything:
  run / folder   the same StartupApproved flag Task Manager's Startup tab uses
  task           Disable-ScheduledTask / Enable-ScheduledTask
  service        start type set to disabled, the original type is kept in the change log
  uwp            the packaged startup task's State value

All machine access goes through a Backend, so tests run against an in-memory fake.
"""
import json
import os
import re
import struct
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field

from yuma.paths import state_dir
from yuma.startup_kb import KEEP, classify

HKCU, HKLM = "HKCU", "HKLM"
CV = r"Software\Microsoft\Windows\CurrentVersion"
APPROVED = CV + r"\Explorer\StartupApproved"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
APPINIT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"
ACTIVE_SETUP = r"SOFTWARE\Microsoft\Active Setup\Installed Components"
UWP_BASE = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"
DISK_MBPS = 100.0  # assumed disk speed that turns a program's boot-time I/O into seconds
IMPACT_MS = {"high": 1500, "medium": 500, "low": 100, "none": 0, "unknown": 0}
USER_WRITABLE = ("\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\", "\\users\\public\\", "\\$recycle.bin\\")
LOLBIN = re.compile(r"-enc\b|-encodedcommand|frombase64string|\bmshta\b|\bwscript\b|\bcscript\b|"
                    r"regsvr32.*(/i:|scrobj)|bitsadmin|certutil.*-urlcache|https?://", re.I)
EXE_RE = re.compile(r"^(.*?\.(?:exe|bat|cmd|com|lnk|vbs|js|ps1|msi))(?:\s|$)", re.I)


@dataclass
class StartupItem:
    key: str
    name: str
    source: str  # run | runonce | folder | task | service | uwp | winlogon | ifeo | appinit | activesetup
    scope: str  # user | machine
    location: str
    command: str = ""
    target: str = ""
    enabled: bool = True
    can_toggle: bool = True
    needs_admin: bool = False
    publisher: str = ""
    signed: bool | None = None
    impact: str = "unknown"  # high | medium | low | unknown
    impact_ms: int = 0
    impact_source: str = ""  # boot log | measured | estimate
    dead: bool = False
    suspicious: list[str] = field(default_factory=list)
    verdict: str = "unknown"  # keep | optional | unknown
    category: str = "other"
    note: str = ""
    protected: bool = False
    duplicates: int = 0
    unused_days: float | None = None
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["extra"] = {k: v for k, v in self.extra.items() if k in ("view", "start", "delayed", "trigger", "user")}
        return d


# ---------------------------------------------------------------------------------------------
# Backend: the only code that touches the machine
# ---------------------------------------------------------------------------------------------
def _parse_lnk_binary(path: str) -> str | None:
    """Thread-safe pure-Python MS-SHLLINK (.lnk) target + arguments reader (zero COM overhead)."""
    try:
        with open(path, "rb") as f:
            data = f.read(65536)
    except OSError:
        return None
    if len(data) < 76 or struct.unpack_from("<I", data, 0)[0] != 0x4C:
        return None
    flags = struct.unpack_from("<I", data, 20)[0]
    has_idlist = bool(flags & 0x01)
    has_linkinfo = bool(flags & 0x02)
    has_name = bool(flags & 0x04)
    has_relpath = bool(flags & 0x08)
    has_workdir = bool(flags & 0x10)
    has_args = bool(flags & 0x20)
    is_unicode = bool(flags & 0x80)
    pos = 76
    if has_idlist:
        if pos + 2 > len(data):
            return None
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    target = ""
    if has_linkinfo:
        if pos + 28 > len(data):
            return None
        li_size, li_hdr, li_flags = struct.unpack_from("<III", data, pos)
        if li_flags & 0x01:  # VolumeIDAndLocalBasePath
            if li_hdr >= 36 and pos + 36 <= len(data):
                uoff = struct.unpack_from("<I", data, pos + 28)[0]
                if uoff and pos + uoff < pos + li_size <= len(data):
                    raw = data[pos + uoff: pos + li_size]
                    # Walk in 2-byte UTF-16-LE code units so a char with low byte 0x00 never causes early truncation
                    end = len(raw) - (len(raw) % 2)
                    for idx in range(0, end, 2):
                        if raw[idx] == 0 and raw[idx + 1] == 0:
                            end = idx
                            break
                    target = raw[:end].decode("utf-16-le", errors="ignore")
            if not target:
                off = struct.unpack_from("<I", data, pos + 16)[0]
                if off and pos + off < pos + li_size <= len(data):
                    raw = data[pos + off: pos + li_size]
                    end = raw.find(b"\x00")
                    if end > 0:
                        target = raw[:end].decode("mbcs" if sys.platform == "win32" else "latin-1", errors="ignore")
        pos += li_size

    def _read_str(p: int) -> tuple[str, int]:
        if p + 2 > len(data):
            return "", len(data)
        cnt = struct.unpack_from("<H", data, p)[0]
        p += 2
        if is_unicode:
            end = p + cnt * 2
            return data[p:end].decode("utf-16-le", errors="ignore"), end
        end = p + cnt
        return data[p:end].decode("mbcs" if sys.platform == "win32" else "latin-1", errors="ignore"), end

    args = ""
    for present, is_arg in ((has_name, False), (has_relpath, False), (has_workdir, False), (has_args, True)):
        if present:
            val, pos = _read_str(pos)
            if is_arg:
                args = val
    if not target:
        return None
    return f'"{target}" {args}'.strip()


class WinBackend:
    """Real Windows access. Reads are cheap; every write goes through reg_set, sc or powershell."""

    @staticmethod
    def _hive(name: str):
        import winreg
        return winreg.HKEY_CURRENT_USER if name == HKCU else winreg.HKEY_LOCAL_MACHINE

    @staticmethod
    def _access(view: int, write: bool = False) -> int:
        import winreg
        flags = winreg.KEY_SET_VALUE | winreg.KEY_CREATE_SUB_KEY if write else winreg.KEY_READ
        return flags | {32: winreg.KEY_WOW64_32KEY, 64: winreg.KEY_WOW64_64KEY}.get(view, 0)

    def reg_values(self, hive: str, path: str, view: int = 0) -> list[tuple[str, object]]:
        import winreg
        out = []
        try:
            with winreg.OpenKey(self._hive(hive), path, 0, self._access(view)) as key:
                i = 0
                while True:
                    try:
                        name, data, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    out.append((name, data))
                    i += 1
        except OSError:
            pass
        return out

    def reg_subkeys(self, hive: str, path: str, view: int = 0) -> list[str]:
        import winreg
        out = []
        try:
            with winreg.OpenKey(self._hive(hive), path, 0, self._access(view)) as key:
                i = 0
                while True:
                    try:
                        out.append(winreg.EnumKey(key, i))
                    except OSError:
                        break
                    i += 1
        except OSError:
            pass
        return out

    def reg_value(self, hive: str, path: str, name: str, view: int = 0):
        import winreg
        try:
            with winreg.OpenKey(self._hive(hive), path, 0, self._access(view)) as key:
                return winreg.QueryValueEx(key, name)[0]
        except OSError:
            return None

    def reg_set(self, hive: str, path: str, name: str, data, kind: str, view: int = 0) -> None:
        import winreg
        typ = winreg.REG_BINARY if kind == "binary" else winreg.REG_DWORD
        with winreg.CreateKeyEx(self._hive(hive), path, 0, self._access(view, write=True)) as key:
            winreg.SetValueEx(key, name, 0, typ, data)

    def env(self, name: str) -> str:
        return os.environ.get(name, "")

    def listdir(self, path: str) -> list[str]:
        try:
            return os.listdir(path)
        except OSError:
            return []

    def exists(self, path: str) -> bool:
        return os.path.exists(path)

    def mtime_size(self, path: str) -> tuple[float, int] | None:
        try:
            st = os.stat(path)
            return st.st_mtime, st.st_size
        except OSError:
            return None

    def resolve_lnk(self, path: str) -> str:
        """Target and arguments of a .lnk shortcut, or the shortcut path when it cannot be read."""
        parsed = _parse_lnk_binary(path)
        if parsed:
            return parsed
        coinit = False
        try:
            import pythoncom  # type: ignore[import-not-found]
            pythoncom.CoInitialize()
            coinit = True
        except Exception:  # noqa: BLE001
            pass
        try:
            import win32com.client  # type: ignore[import-not-found]
            sh = win32com.client.Dispatch("WScript.Shell").CreateShortCut(path)
            return f'"{sh.TargetPath}" {sh.Arguments}'.strip() if sh.TargetPath else path
        except Exception:  # noqa: BLE001 - COM can fail in many ways; the path is a fine fallback
            return path
        finally:
            if coinit:
                try:
                    pythoncom.CoUninitialize()
                except Exception:  # noqa: BLE001
                    pass

    def powershell(self, script: str, env: dict | None = None, timeout: float = 90) -> str:
        script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                           env=dict(os.environ, **(env or {})), capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, creationflags=0x08000000)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout or "powershell failed").strip()[:300])
        return r.stdout or ""

    def sc(self, *args: str) -> tuple[bool, str]:
        r = subprocess.run(["sc", *args], capture_output=True, text=True, errors="replace", timeout=30,
                           creationflags=0x08000000)
        return r.returncode == 0, ((r.stdout or r.stderr) or "").strip()[:300]

    def services(self) -> list[dict]:
        import psutil
        import winreg

        out = []
        for svc in psutil.win_service_iter():
            try:
                info = svc.as_dict(attrs=["name", "display_name", "binpath", "status", "username"])
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
            path = rf"SYSTEM\CurrentControlSet\Services\{info['name']}"
            start = None
            stype = 0
            delayed = False
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ) as key:
                    try:
                        start = winreg.QueryValueEx(key, "Start")[0]
                    except OSError:
                        pass
                    try:
                        stype = winreg.QueryValueEx(key, "Type")[0] or 0
                    except OSError:
                        pass
                    try:
                        delayed = bool(winreg.QueryValueEx(key, "DelayedAutostart")[0])
                    except OSError:
                        pass
            except OSError:
                continue
            if start is None or not (stype & 0x30):  # not a user-mode service
                continue
            out.append({"name": info["name"], "display": info.get("display_name") or "",
                        "binpath": info.get("binpath") or "", "start": int(start),
                        "delayed": delayed,
                        "status": info.get("status") or "", "user": info.get("username") or ""})
        return out

    def current_user(self) -> str:
        return os.environ.get("USERNAME", "").lower()

    def is_admin(self) -> bool:
        from yuma.admin import is_admin
        return is_admin()


# ---------------------------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------------------------
def parse_target(command: str, env=os.environ.get) -> str:
    """Best guess at the executable a startup command line runs. `env` maps a variable name to its value."""
    cmd = _expand(command or "", env).strip().rstrip(",")
    cmd = cmd.removeprefix("\\??\\").strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    m = EXE_RE.match(cmd)
    return m.group(1) if m else (cmd.split(" ", 1)[0] if cmd else "")


def _expand(text: str, env) -> str:
    return re.sub(r"%([^%]+)%", lambda m: env(m.group(1)) or m.group(0), text)


def _filetime_now() -> bytes:
    return struct.pack("<Q", int((time.time() + 11644473600) * 10_000_000))


def approved_enabled(data) -> bool:
    """StartupApproved value: first byte even = enabled, odd (3) = disabled. Missing = enabled."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        return True
    return data[0] % 2 == 0


def _is_microsoft_service(binpath: str) -> bool:
    low = binpath.lower().replace("/", "\\")
    return ("svchost.exe" in low or "\\windows\\" in low or "\\windowsapps\\" in low
            or "windows defender" in low or "\\microsoft\\edge" in low)


def _stem(path: str) -> str:
    base = os.path.basename(path.replace("/", "\\"))
    return os.path.splitext(base)[0]


# ---------------------------------------------------------------------------------------------
# collectors
# ---------------------------------------------------------------------------------------------
def collect_run(b) -> list[StartupItem]:
    items = []
    for hive, scope in ((HKCU, "user"), (HKLM, "machine")):
        for view, sub, tag in ((64, "Run", ""), (32, "Run32", "32")) if hive == HKLM else ((0, "Run", ""),):
            for once in (False, True):
                path = CV + (r"\RunOnce" if once else r"\Run")
                for name, data in b.reg_values(hive, path, view):
                    if not name:
                        continue
                    appr = b.reg_value(hive, APPROVED + "\\" + sub, name) if not once else None
                    src = "runonce" if once else "run"
                    items.append(StartupItem(
                        key=f"{src}{tag}|{scope}|{name.lower()}", name=name, source=src, scope=scope,
                        location=f"{hive}\\{path}" + (" (32-bit)" if view == 32 else ""), command=str(data),
                        enabled=approved_enabled(appr) if not once else True, can_toggle=not once,
                        needs_admin=hive == HKLM,
                        extra={"hive": hive, "approved": (hive, APPROVED + "\\" + sub), "approved_name": name,
                               "view": view}))
    return items


def collect_folder(b) -> list[StartupItem]:
    items = []
    for scope, hive, env_name in (("user", HKCU, "APPDATA"), ("machine", HKLM, "PROGRAMDATA")):
        base = b.env(env_name)
        if not base:
            continue
        folder = base + r"\Microsoft\Windows\Start Menu\Programs\Startup"
        for fname in b.listdir(folder):
            if fname.lower() == "desktop.ini":
                continue
            full = folder + "\\" + fname
            cmd = b.resolve_lnk(full) if fname.lower().endswith(".lnk") else full
            appr = b.reg_value(hive, APPROVED + r"\StartupFolder", fname)
            items.append(StartupItem(
                key=f"folder|{scope}|{fname.lower()}", name=fname, source="folder", scope=scope, location=folder,
                command=cmd, enabled=approved_enabled(appr), needs_admin=hive == HKLM,
                extra={"hive": hive, "approved": (hive, APPROVED + r"\StartupFolder"), "approved_name": fname}))
    return items


_TASK_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$rows = foreach ($t in Get-ScheduledTask) {
  $trig = @($t.Triggers | Where-Object { $_.CimClass.CimClassName -in 'MSFT_TaskLogonTrigger','MSFT_TaskBootTrigger' })
  if ($trig.Count -gt 0) {
    $a = @($t.Actions)[0]
    [pscustomobject]@{Name=$t.TaskName; Path=$t.TaskPath; State=[string]$t.State; Exec=$a.Execute;
      Args=$a.Arguments; User=$t.Principal.UserId; Trigger=(($trig | ForEach-Object { $_.CimClass.CimClassName }) -join ',')}
  }
}
@($rows) | ConvertTo-Json -Compress
"""


def _json_list(text: str) -> list[dict]:
    text = text.strip()
    if not text or text == "null":
        return []
    data = json.loads(text)
    return data if isinstance(data, list) else [data]


def collect_tasks(b, include_system: bool = False) -> list[StartupItem]:
    items = []
    me = b.current_user()
    for t in _json_list(b.powershell(_TASK_PS)):
        path, name = t.get("Path") or "\\", t.get("Name") or ""
        if not name or (not include_system and path.lower().startswith("\\microsoft\\windows\\")):
            continue
        user = (t.get("User") or "").lower()
        mine = bool(me) and user.split("\\")[-1] == me
        trig = "boot" if "Boot" in (t.get("Trigger") or "") else "logon"
        items.append(StartupItem(
            key=f"task|{'user' if mine else 'machine'}|{(path + name).lower()}", name=name, source="task",
            scope="user" if mine else "machine", location="Task Scheduler " + path,
            command=f"{t.get('Exec') or ''} {t.get('Args') or ''}".strip(), enabled=t.get("State") != "Disabled",
            needs_admin=not mine, extra={"path": path, "task": name, "trigger": trig, "user": t.get("User") or ""}))
    return items


def collect_services(b, yuma_touched: set[str] | None = None) -> list[StartupItem]:
    """Third-party auto-start services, plus any service yuma disabled (so it can be turned back on)."""
    touched = {k.lower() for k in (yuma_touched or set())}
    items = []
    for s in b.services():
        key = f"service|machine|{s['name'].lower()}"
        if _is_microsoft_service(s["binpath"]):
            continue
        if s["start"] != 2 and not (s["start"] == 4 and key in touched):
            continue
        items.append(StartupItem(
            key=key, name=s["display"] or s["name"], source="service", scope="machine",
            location=f"Service {s['name']}", command=s["binpath"], enabled=s["start"] != 4, needs_admin=True,
            extra={"service": s["name"], "start": s["start"], "delayed": s["delayed"], "user": s["user"]}))
    return items


def collect_uwp(b) -> list[StartupItem]:
    items = []
    for pkg in b.reg_subkeys(HKCU, UWP_BASE):
        for task in b.reg_subkeys(HKCU, UWP_BASE + "\\" + pkg):
            path = f"{UWP_BASE}\\{pkg}\\{task}"
            state = b.reg_value(HKCU, path, "State")
            if state is None:
                continue
            app = pkg.split("_")[0]
            items.append(StartupItem(
                key=f"uwp|user|{pkg.lower()}/{task.lower()}", name=f"{app} ({task})", source="uwp", scope="user",
                location="Packaged app startup task", command=pkg, enabled=state in (2, 4),
                can_toggle=state not in (3, 4), extra={"reg": path}))
    return items


def collect_persistence(b) -> list[StartupItem]:
    """Spots malware likes. Listed and flagged, never toggled."""
    items = []

    def add(key, name, source, location, command, flags=(), protected=False):
        items.append(StartupItem(key=key, name=name, source=source, scope="machine", location=location,
                                 command=command, can_toggle=False, protected=protected,
                                 suspicious=list(flags)))

    shell = b.reg_value(HKLM, WINLOGON, "Shell")
    if shell is not None:
        ok = str(shell).strip().lower() == "explorer.exe"
        add("winlogon|machine|shell", "Winlogon Shell", "winlogon", "HKLM\\" + WINLOGON, str(shell),
            [] if ok else ["Shell is not explorer.exe"], protected=True)
    init = b.reg_value(HKLM, WINLOGON, "Userinit")
    if init is not None:
        ok = str(init).strip().lower().rstrip(",").endswith("system32\\userinit.exe")
        add("winlogon|machine|userinit", "Winlogon Userinit", "winlogon", "HKLM\\" + WINLOGON, str(init),
            [] if ok else ["Userinit has extra programs"], protected=True)
    dlls = b.reg_value(HKLM, APPINIT, "AppInit_DLLs")
    if dlls and str(dlls).strip() and b.reg_value(HKLM, APPINIT, "LoadAppInit_DLLs") == 1:
        add("appinit|machine|dlls", "AppInit_DLLs", "appinit", "HKLM\\" + APPINIT, str(dlls),
            ["DLL injected into every app"])
    for exe in b.reg_subkeys(HKLM, IFEO):
        dbg = b.reg_value(HKLM, IFEO + "\\" + exe, "Debugger")
        if dbg:
            add(f"ifeo|machine|{exe.lower()}", f"IFEO debugger for {exe}", "ifeo", "HKLM\\" + IFEO, str(dbg),
                ["debugger hijack: runs this instead of the app"])
    for guid in b.reg_subkeys(HKLM, ACTIVE_SETUP):
        stub = b.reg_value(HKLM, ACTIVE_SETUP + "\\" + guid, "StubPath")
        if stub:
            label = b.reg_value(HKLM, ACTIVE_SETUP + "\\" + guid, "") or guid
            add(f"activesetup|machine|{guid.lower()}", str(label), "activesetup", "HKLM\\" + ACTIVE_SETUP, str(stub))
    return items


# ---------------------------------------------------------------------------------------------
# enrichment
# ---------------------------------------------------------------------------------------------
_SIG_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$paths = $env:YUMA_PATHS | ConvertFrom-Json
$rows = foreach ($p in @($paths)) {
  $s = Get-AuthenticodeSignature -LiteralPath $p
  [pscustomobject]@{Path=$p; Status=[string]$s.Status; Subject=[string]$s.SignerCertificate.Subject}
}
@($rows) | ConvertTo-Json -Compress
"""


def _publisher(subject: str) -> str:
    m = re.search(r'CN=(?:"([^"]+)"|([^,]+))', subject or "")
    return (m.group(1) or m.group(2)).strip() if m else ""


def signatures(b, paths: list[str]) -> dict[str, dict]:
    """{lowercase path: {status, publisher}}. Cached by path, mtime and size so a rescan is cheap."""
    cache_file = state_dir() / "startup_sigs.json"
    try:
        cache = json.loads(cache_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cache = {}
    out, todo = {}, []
    for p in dict.fromkeys(paths):
        ms = b.mtime_size(p)
        if ms is None:
            continue
        stamp = f"{ms[0]:.0f}|{ms[1]}"
        hit = cache.get(p.lower())
        if hit and hit.get("stamp") == stamp:
            out[p.lower()] = hit
        else:
            todo.append((p, stamp))
    for i in range(0, len(todo), 40):
        chunk = todo[i:i + 40]
        try:
            rows = _json_list(b.powershell(_SIG_PS, env={"YUMA_PATHS": json.dumps([p for p, _ in chunk])}, timeout=120))
        except (RuntimeError, ValueError, subprocess.SubprocessError, OSError):
            continue
        stamps = {p.lower(): s for p, s in chunk}
        for r in rows:
            low = (r.get("Path") or "").lower()
            if low in stamps:
                out[low] = cache[low] = {"status": r.get("Status") or "", "publisher": _publisher(r.get("Subject") or ""),
                                         "stamp": stamps[low]}
    # Prune entries for uninstalled binaries that no longer exist on disk so startup_sigs.json stays bounded
    if len(cache) > 200:
        live = {p.lower() for p in paths}
        cache = {k: v for k, v in cache.items() if k in live or b.mtime_size(k) is not None}
    try:
        from yuma.fsio import atomic_write_text, state_lock

        with state_lock("startup_sigs"):
            atomic_write_text(cache_file, json.dumps(cache))
    except OSError:
        pass
    return out


_DEGRADE_PS = r"""
$ErrorActionPreference = 'Stop'
$rows = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=101} -MaxEvents 300 | ForEach-Object {
  $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{Name=$d['Name']; Friendly=$d['FriendlyName']; Degr=[int]$d['DegradationTime']}
}
@($rows) | ConvertTo-Json -Compress
"""


def boot_degradation(b) -> dict[str, int]:
    """{lowercase app name: worst boot slow-down in ms} from the Windows boot diagnostics log. Often needs
    admin and is empty on machines that never logged it, so callers treat it as a bonus signal."""
    try:
        rows = _json_list(b.powershell(_DEGRADE_PS, timeout=60))
    except (RuntimeError, ValueError, subprocess.SubprocessError, OSError):
        return {}
    out: dict[str, int] = {}
    for r in rows:
        for label in (r.get("Name"), r.get("Friendly")):
            if label:
                out[label.lower()] = max(out.get(label.lower(), 0), int(r.get("Degr") or 0))
    return out


def running_stats() -> dict[str, dict]:
    """{lowercase exe path: {rss, cpu_s, windows}} summed over running processes."""
    import psutil
    out: dict[str, dict] = {}
    for p in psutil.process_iter(["exe", "memory_info", "cpu_times"]):
        try:
            exe = (p.info["exe"] or "").lower()
            if not exe:
                continue
            s = out.setdefault(exe, {"rss": 0, "cpu_s": 0.0, "pids": []})
            s["rss"] += p.info["memory_info"].rss if p.info["memory_info"] else 0
            ct = p.info["cpu_times"]
            s["cpu_s"] += (ct.user + ct.system) if ct else 0.0
            s["pids"].append(p.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return out


def estimate_impact(degr_ms: int | None, proc: dict | None, measured: dict | None = None) -> tuple[str, int]:
    """(level, ms). Windows' boot diagnostics win, then what yuma measured during real boots (CPU seconds plus
    disk time the program used before the machine settled), otherwise a guess from the running process."""
    if degr_ms:
        lvl = "high" if degr_ms >= 1000 else "medium" if degr_ms >= 300 else "low"
        return lvl, degr_ms
    if measured:
        ms = int(measured["cpu_s"] * 1000 + measured["io_mb"] / DISK_MBPS * 1000)
        return ("high" if ms >= 2500 else "medium" if ms >= 800 else "low"), ms
    if proc:
        mb, cpu = proc["rss"] / 1048576, proc["cpu_s"]
        lvl = "high" if cpu >= 30 or mb >= 400 else "medium" if cpu >= 5 or mb >= 150 else "low"
        return lvl, IMPACT_MS[lvl]
    return "unknown", 0


def _flags(it: StartupItem, sig: dict | None) -> list[str]:
    flags = list(it.suspicious)
    low = it.target.lower().replace("/", "\\")
    unsigned = sig is not None and sig["status"] not in ("Valid",)
    if sig is not None and sig["status"] in ("HashMismatch", "NotTrusted"):
        flags.append("signature invalid")
    if unsigned and any(p in low for p in USER_WRITABLE):
        flags.append("unsigned program in a user-writable folder")
    elif any(p in low for p in ("\\temp\\", "\\downloads\\")):
        flags.append("runs from a temp or downloads folder")
    if LOLBIN.search(it.command):
        flags.append("script or download-and-run command line")
    return list(dict.fromkeys(flags))


def enrich(items: list[StartupItem], b, *, sigs: dict | None = None, degr: dict | None = None,
           procs: dict | None = None, measured: dict | None = None) -> None:
    for it in items:
        it.target = "" if it.source == "uwp" else parse_target(it.command, b.env)
        if re.match(r"^[a-zA-Z]:\\", it.target) and not b.exists(it.target):
            it.dead = True
    targets = [it.target for it in items if it.target and not it.dead and re.match(r"^[a-zA-Z]:\\", it.target)]
    sigs = sigs if sigs is not None else signatures(b, targets)
    degr = degr if degr is not None else {}
    procs = procs if procs is not None else {}
    measured = measured or {}
    by_target: dict[str, list[StartupItem]] = {}
    for it in items:
        sig = sigs.get(it.target.lower())
        if sig:
            it.signed = sig["status"] == "Valid"
            it.publisher = sig["publisher"]
        stem = _stem(it.target)
        it.verdict, it.category, it.note = classify(it.name, stem)
        it.protected = it.protected or it.verdict == KEEP or it.source in ("winlogon", "ifeo", "appinit")
        it.suspicious = _flags(it, sig)
        if it.dead:
            it.note = (it.note + " " if it.note else "") + "Target file is missing; this entry does nothing."
        if it.source not in ("runonce",) and it.can_toggle or it.source == "service":
            d = degr.get(os.path.basename(it.target).lower()) or degr.get(stem.lower()) or degr.get(it.name.lower())
            m, proc = measured.get(it.target.lower()), procs.get(it.target.lower())
            it.impact, it.impact_ms = estimate_impact(d, proc, None if d else m)
            it.impact_source = "boot log" if d else "measured" if m else "estimate" if proc else ""
        if it.target:
            by_target.setdefault(it.target.lower(), []).append(it)
    for group in by_target.values():
        if len(group) > 1:
            for it in group:
                it.duplicates = len(group) - 1
                it.note = (it.note + " " if it.note else "") + f"Same program also starts from {len(group) - 1} other place(s)."


def scan(b=None, *, include_system: bool = False, yuma_touched: set[str] | None = None, deep: bool = True,
         measured: dict | None = None, procs: dict | None = None) -> list[StartupItem]:
    """Every startup item, enriched. deep=False skips the slow lookups (signatures, boot log).
    `measured` is {lowercase exe path: {cpu_s, io_mb}} from yuma's own boot probe."""
    b = b or WinBackend()
    items = [*collect_run(b), *collect_folder(b)]
    for fn in (lambda: collect_tasks(b, include_system), lambda: collect_services(b, yuma_touched),
               lambda: collect_uwp(b), lambda: collect_persistence(b)):
        try:
            items += fn()
        except Exception:  # noqa: BLE001 - one broken source (no admin, no PowerShell) must not hide the rest
            continue
    if deep:
        if procs is None:
            try:
                procs = running_stats()
            except Exception:  # noqa: BLE001
                procs = {}
        enrich(items, b, degr=boot_degradation(b), procs=procs, measured=measured)
    else:
        enrich(items, b, sigs={}, degr={}, procs={})
    items.sort(key=lambda i: (i.source in ("winlogon", "ifeo", "appinit", "activesetup", "runonce"),
                              -IMPACT_MS.get(i.impact, 0), i.name.lower()))
    return items


# ---------------------------------------------------------------------------------------------
# toggle primitive (no logging, no policy: see startup_ops)
# ---------------------------------------------------------------------------------------------
def set_state(b, item: StartupItem, enabled: bool, restore: dict | None = None) -> None:
    """Apply the on/off state. Raises on failure. `restore` is {'start': int, 'delayed': bool} for services."""
    if not item.can_toggle:
        raise ValueError(f"{item.source} entries cannot be toggled")
    src = item.source
    if src in ("run", "folder"):
        hive, path = item.extra["approved"]
        data = (b"\x02\x00\x00\x00" + b"\x00" * 8) if enabled else (b"\x03\x00\x00\x00" + _filetime_now())
        b.reg_set(hive, path, item.extra["approved_name"], data, "binary")
    elif src == "task":
        verb = "Enable" if enabled else "Disable"
        b.powershell(f"$ErrorActionPreference='Stop'; {verb}-ScheduledTask -TaskPath $env:YUMA_TP -TaskName $env:YUMA_TN | Out-Null",
                     env={"YUMA_TP": item.extra["path"], "YUMA_TN": item.extra["task"]})
    elif src == "service":
        if enabled:
            r = restore or {}
            mode = "delayed-auto" if r.get("delayed") else {2: "auto", 3: "demand"}.get(r.get("start", 2), "auto")
        else:
            mode = "disabled"
        ok, msg = b.sc("config", item.extra["service"], "start=", mode)
        if not ok:
            raise RuntimeError(msg or "sc config failed")
    elif src == "uwp":
        b.reg_set(HKCU, item.extra["reg"], "State", 2 if enabled else 1, "dword")
    else:
        raise ValueError(f"unsupported source {src}")


def boot_cost(items: list[StartupItem]) -> dict:
    """Summary used by the health score and the dashboard header."""
    on = [i for i in items if i.enabled and i.can_toggle]
    return {"enabled": len(on), "high": sum(1 for i in on if i.impact == "high"),
            "est_seconds": round(sum(i.impact_ms for i in on) / 1000, 1),
            "suspicious": sum(1 for i in items if i.suspicious), "dead": sum(1 for i in items if i.dead)}


if __name__ == "__main__":  # quick manual check: python -m yuma.startup
    for it in scan(deep="--fast" not in sys.argv):
        print(f"{'on ' if it.enabled else 'off'} {it.source:9} {it.name[:40]:40} {it.impact:8} {it.verdict}")
