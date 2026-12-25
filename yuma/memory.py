"""Who eats the RAM: per-process and per-app memory, system pressure, leaks, spikes and kernel growth.

Processes are grouped by executable name (30 `chrome.exe` become one row), because that is how people
think about "what is using my memory". Working set is shared between processes of one app, so the group
sum can overcount a little; `private` (private bytes) is shown beside it. Windows services hide inside
`svchost.exe`, so the biggest processes are labelled with the services they host.

Finding kinds:
- leak: a group whose memory keeps climbing (enough samples, a steady slope, few dips).
- spike: a group that jumped by a lot within the last hour (a new heavy app, or a runaway one).
- session drift: memory that no process owns (kernel, drivers, non-paged pool) growing since the first
  sample after boot. Only a reboot gives that back.
- commit: Windows refuses allocations near 100% of the commit limit even when RAM looks free.
"""
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field

_CMDLINE_LOCK = threading.Lock()
_CMDLINE_CACHE: dict[tuple[int, float], list[str]] = {}

MB = 1024**2
GB = 1024**3

# Not "apps" the user can close. Shown, but never suggested as something to quit.
SYSTEM_NAMES = {
    # Windows
    "system", "registry", "memory compression", "memcompression", "secure system", "smss.exe",
    "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
    "winlogon.exe", "fontdrvhost.exe", "msmpeng.exe", "nissrv.exe", "searchindexer.exe",
    "sihost.exe", "ctfmon.exe", "audiodg.exe", "wudfhost.exe", "spoolsv.exe", "system idle process",
    "vmmem", "vmmemwsl",
    # Linux
    "systemd", "init", "kthreadd", "systemd-journald", "systemd-udevd", "systemd-logind",
    "systemd-resolved", "systemd-networkd", "dbus-daemon", "dbus-broker", "polkitd",
    "networkmanager", "wpa_supplicant", "udevd", "cron", "rsyslogd", "snapd", "containerd",
    "dockerd", "pipewire", "wireplumber", "pulseaudio", "gdm", "gdm3", "sddm", "lightdm",
    # macOS
    "kernel_task", "launchd", "logd", "coreaudiod", "mds", "mds_stores", "opendirectoryd",
    "configd", "powerd", "distnoted", "cfprefsd", "trustd", "securityd", "notifyd", "diskarbitrationd",
}
# Closing these breaks the desktop or the session that is running this tool.
NEVER_CLOSE = SYSTEM_NAMES | {
    # Windows
    "explorer.exe", "yuma.exe", "python.exe", "pythonw.exe", "cmd.exe", "powershell.exe",
    "pwsh.exe", "windowsterminal.exe", "conhost.exe", "claude.exe", "taskmgr.exe",
    "startmenuexperiencehost.exe", "shellexperiencehost.exe", "searchhost.exe",
    "runtimebroker.exe", "taskhostw.exe", "dllhost.exe", "lockapp.exe", "logonui.exe",
    # Linux & macOS shells / compositors / session managers
    "xorg", "xwayland", "gnome-shell", "kwin_wayland", "kwin_x11", "mutter", "sway", "hyprland",
    "sshd", "login", "bash", "zsh", "fish", "sh", "tmux", "screen", "python", "python3", "yuma",
    "windowserver", "loginwindow", "finder", "dock", "systemuiserver", "controlcenter",
}
BROWSERS = {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe",
            "chrome", "chromium", "chromium-browser", "firefox", "google chrome", "microsoft edge", "safari"}

MIN_TRACK_BYTES = 40 * MB  # groups smaller than this are not tracked for growth
LEAK_MIN_SAMPLES = 20
LEAK_MIN_SPAN_S = 600
LEAK_MIN_RATE = 100 * MB  # bytes per hour
LEAK_MIN_GROWTH = 80 * MB
LEAK_MIN_RISING = 0.7  # share of steps that did not go down
SPIKE_MIN_NOW = 1 * GB
SPIKE_MIN_JUMP = 800 * MB
SPIKE_MIN_SPAN_S = 60
DRIFT_MIN_BYTES = 1500 * MB  # unowned memory growth since baseline that is worth a line
DRIFT_MIN_POOL = 300 * MB  # non-paged pool growth (drivers) worth a line
DRIFT_MIN_AGE_S = 2 * 3600
CMDLINE_MIN_COUNT = 4  # only multi-process apps get their command lines read


@dataclass
class ProcMem:
    pid: int
    name: str
    rss: int
    private: int = 0
    create_time: float = 0.0
    cmdline: list = field(default_factory=list)


@dataclass
class GroupMem:
    name: str
    count: int
    rss: int
    private: int
    top_pid: int
    top_rss: int
    oldest: float
    system: bool


@dataclass
class SysMem:
    total: int
    available: int
    percent: float
    swap_used: int = 0
    swap_total: int = 0
    boot_time: float = 0.0
    commit_total: int = 0
    commit_limit: int = 0
    commit_peak: int = 0
    nonpaged: int = 0
    paged: int = 0
    system_cache: int = 0
    handle_count: int = 0
    thread_count: int = 0

    @property
    def used(self) -> int:
        return self.total - self.available


@dataclass
class Leak:
    name: str
    rate_per_h: float
    growth: int
    span_s: float
    now: int


@dataclass
class Spike:
    name: str
    before: int
    now: int
    span_s: float


# ---- sampling ----
def sample_processes(*, stop=None) -> list[ProcMem]:
    import psutil

    out: list[ProcMem] = []
    ps_by_key: dict[tuple[int, float], object] = {}
    for p in psutil.process_iter(["pid", "name", "memory_info", "create_time"]):
        if stop is not None and stop.is_set():
            return []
        i = p.info
        mi = i.get("memory_info")
        if mi is None:  # access denied (protected process) or already gone
            continue
        ct = i.get("create_time") or 0.0
        pm = ProcMem(i["pid"], i.get("name") or "?", int(mi.rss), int(getattr(mi, "private", 0) or 0), ct)
        out.append(pm)
        ps_by_key[(pm.pid, ct)] = p
    counts: dict[str, int] = {}
    live_keys: set[tuple[int, float]] = set()
    for p in out:
        counts[p.name.lower()] = counts.get(p.name.lower(), 0) + 1
        live_keys.add((p.pid, p.create_time))
    with _CMDLINE_LOCK:
        # Evict exited processes so the cache never leaks memory across weeks of sampling.
        stale = [k for k in _CMDLINE_CACHE if k not in live_keys]
        for k in stale:
            del _CMDLINE_CACHE[k]
    for p in out:  # command lines are slow to read, so only for multi-process apps (browsers, Electron)
        if stop is not None and stop.is_set():
            return []
        if counts[p.name.lower()] >= CMDLINE_MIN_COUNT and p.name.lower() not in SYSTEM_NAMES:
            key = (p.pid, p.create_time)
            with _CMDLINE_LOCK:
                cached = _CMDLINE_CACHE.get(key)
            if cached is not None:
                p.cmdline = cached
                continue
            ps_obj = ps_by_key.get(key)
            try:
                # Re-use the yielded Process object and verify create_time to guard against PID reuse.
                if ps_obj is None:
                    ps_obj = psutil.Process(p.pid)
                if p.create_time and abs(ps_obj.create_time() - p.create_time) >= 0.5:
                    continue
                cmd = ps_obj.cmdline()
                p.cmdline = cmd
                with _CMDLINE_LOCK:
                    _CMDLINE_CACHE[key] = cmd
            except psutil.AccessDenied:
                # Negative-cache AccessDenied so protected multi-process apps aren't re-queried every tick.
                with _CMDLINE_LOCK:
                    _CMDLINE_CACHE[key] = []
            except Exception:  # noqa: BLE001 - gone
                pass
    return out


def perf_info() -> dict:
    """Commit charge and kernel pools (bytes) from GetPerformanceInfo. Empty off Windows."""
    if sys.platform != "win32":
        return {}
    from yuma._win32 import performance_info

    return performance_info()


def sample_system() -> SysMem:
    import psutil

    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    return SysMem(vm.total, vm.available, float(vm.percent), sw.used, sw.total, psutil.boot_time(), **perf_info())


def service_map(*, stop=None) -> dict[int, list[str]]:
    """pid -> display names of the services it hosts (svchost.exe and friends). Empty off Windows."""
    import psutil

    if not hasattr(psutil, "win_service_iter"):
        return {}
    out: dict[int, list[str]] = {}
    try:
        for s in psutil.win_service_iter():
            if stop is not None and stop.is_set():
                return {}
            try:
                d = s.as_dict(attrs=["status", "pid", "display_name", "name"])
            except Exception:  # noqa: BLE001 - one broken service must not hide the rest
                continue
            if d.get("status") == "running" and d.get("pid"):
                out.setdefault(d["pid"], []).append(d.get("display_name") or d.get("name") or "?")
    except Exception:  # noqa: BLE001
        return {}
    return out


# ---- grouping and roles ----
def group_procs(procs: list[ProcMem]) -> list[GroupMem]:
    groups: dict[str, GroupMem] = {}
    for p in procs:
        key = p.name.lower()
        g = groups.get(key)
        if g is None:
            groups[key] = GroupMem(p.name, 1, p.rss, p.private, p.pid, p.rss,
                                   p.create_time or time.time(), key in SYSTEM_NAMES)
            continue
        g.count += 1
        g.rss += p.rss
        g.private += p.private
        if p.rss > g.top_rss:
            g.top_pid, g.top_rss = p.pid, p.rss
        if p.create_time and p.create_time < g.oldest:
            g.oldest = p.create_time
    return sorted(groups.values(), key=lambda g: -g.rss)


def role_of(cmdline: list) -> str:
    """What a Chromium or Electron process is for, from its flags. No `--type` means the main process."""
    kind = sub = None
    ext = False
    for a in cmdline:
        if a.startswith("--type="):
            kind = a[7:]
        elif a.startswith("--utility-sub-type="):
            sub = a.rsplit(".", 1)[-1]
        elif a == "--extension-process":
            ext = True
    if kind is None:
        return "browser"
    if kind == "renderer":
        return "extension" if ext else "tab"
    if kind == "gpu-process":
        return "gpu"
    if kind == "utility":
        return f"utility:{sub}" if sub else "utility"
    return kind


def roles_by_app(procs: list[ProcMem]) -> dict[str, list[dict]]:
    """lower exe name -> [{role, count, rss}], biggest first, for apps whose processes carry Chromium flags."""
    acc: dict[str, dict[str, list[int]]] = {}
    flagged: set[str] = set()
    for p in procs:
        if any(a.startswith("--type=") for a in p.cmdline):
            flagged.add(p.name.lower())
    for p in procs:
        key = p.name.lower()
        if key not in flagged or not p.cmdline:
            continue
        role = role_of(p.cmdline) or "other"
        slot = acc.setdefault(key, {}).setdefault(role, [0, 0])
        slot[0] += 1
        slot[1] += p.rss
    return {k: sorted(({"role": r, "count": c, "rss": b} for r, (c, b) in v.items()), key=lambda x: -x["rss"])
            for k, v in acc.items()}


# ---- growth ----
def slope_per_hour(series: list[tuple[float, int]]) -> float:
    """Least-squares bytes per hour over (ts, bytes) points."""
    n = len(series)
    if n < 2:
        return 0.0
    t0 = series[0][0]
    xs = [(t - t0) / 3600 for t, _ in series]
    ys = [b for _, b in series]
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den if den else 0.0


def leak_check(name: str, series: list[tuple[float, int]]) -> Leak | None:
    if len(series) < LEAK_MIN_SAMPLES:
        return None
    span = series[-1][0] - series[0][0]
    if span < LEAK_MIN_SPAN_S:
        return None
    growth = series[-1][1] - series[0][1]
    steps = [b - a for (_, a), (_, b) in zip(series, series[1:])]
    rising = sum(1 for s in steps if s >= 0) / len(steps)
    rate = slope_per_hour(series)
    if growth < LEAK_MIN_GROWTH or rate < LEAK_MIN_RATE or rising < LEAK_MIN_RISING:
        return None
    return Leak(name, rate, growth, span, series[-1][1])


def spike_check(name: str, series: list[tuple[float, int]]) -> Spike | None:
    """`series` has zeros for samples where the app was not running, so a fresh 3 GB app is a spike."""
    if len(series) < 3 or series[-1][0] - series[0][0] < SPIKE_MIN_SPAN_S:
        return None
    now = series[-1][1]
    before = min(b for _, b in series)
    if now < SPIKE_MIN_NOW or now - before < SPIKE_MIN_JUMP or now < 4 * max(before, 1):
        return None
    return Spike(name, before, now, series[-1][0] - series[0][0])


# ---- joins ----
def startup_ram(items: list, all_groups: dict[str, tuple[str, int, int]], limit: int = 8) -> list[dict]:
    """Enabled startup items whose program is running now, with the RAM it holds. Matching is by exe name."""
    out, seen = [], set()
    for it in items or []:
        if not getattr(it, "enabled", False) or it.source in ("service", "winlogon", "ifeo", "appinit"):
            continue
        exe = os.path.basename((it.target or "").replace("/", "\\").replace("\\", os.sep)).lower()
        hit = all_groups.get(exe)
        if not exe or hit is None or exe in seen:
            continue
        seen.add(exe)
        out.append({"key": it.key, "name": it.name, "exe": hit[0], "count": hit[1], "rss": hit[2],
                    "source": it.source})
    return sorted(out, key=lambda r: -r["rss"])[:limit]


def ram_by_exe(items: list, all_groups: dict[str, tuple[str, int, int]]) -> dict[str, tuple[int, int]]:
    """startup item key -> (rss, process count) for the running instances of its exe."""
    out = {}
    for it in items or []:
        exe = os.path.basename((it.target or "").replace("/", "\\").replace("\\", os.sep)).lower()
        hit = all_groups.get(exe) if exe else None
        if hit:
            out[it.key] = (hit[2], hit[1])
    return out


def _accounted_ram(procs: list[ProcMem]) -> int:
    """Additive per-process RAM without double-counting shared working set pages across processes.
    Falls back to rss when private bytes are unavailable (e.g. synthetic test ProcMem objects)."""
    return sum((min(p.rss, p.private) if p.private > 0 else p.rss) for p in procs)


@dataclass
class MemTracker:
    """Rolling history of group sizes and system pressure. One writer; `latest` is the last view."""
    keep: int = 120
    top: int = 15
    sys_keep: int = 360
    _hist: deque = field(default_factory=deque)  # (ts, {name: rss})
    _sys: deque = field(default_factory=deque)  # (ts, percent, used)
    _names: dict = field(default_factory=dict)  # lower -> display
    all_groups: dict = field(default_factory=dict)  # lower -> (display, count, rss), latest sample
    latest: dict | None = None

    def __post_init__(self):
        self._hist = deque(maxlen=self.keep)
        self._sys = deque(maxlen=self.sys_keep)

    def _build_series(self) -> tuple[dict[str, list[tuple[float, int]]], dict[str, list[tuple[float, int]]]]:
        """Single pass over _hist returning (present_series, zero_filled_series) for all tracked names."""
        present: dict[str, list[tuple[float, int]]] = {}
        for t, d in self._hist:
            for k, v in d.items():
                present.setdefault(k, []).append((t, v))
        if not present:
            return {}, {}
        zeroed: dict[str, list[tuple[float, int]]] = {k: [] for k in present}
        for t, d in self._hist:
            for k, lst in zeroed.items():
                lst.append((t, d.get(k, 0)))
        return present, zeroed

    def add(self, ts: float, procs: list[ProcMem], system: SysMem, services: dict | None = None,
            baseline: dict | None = None, startup_items: list | None = None) -> dict:
        groups = group_procs(procs)
        self._hist.append((ts, {g.name.lower(): g.rss for g in groups if g.rss >= MIN_TRACK_BYTES}))
        self.all_groups = {g.name.lower(): (g.name, g.count, g.rss) for g in groups}
        self._names.update({g.name.lower(): g.name for g in groups})
        present_series, zero_series = self._build_series()
        # Prune _names for vanished apps no longer in history or current snapshot (prevents unbounded growth).
        active_keys = set(self.all_groups) | set(present_series)
        if len(self._names) > len(active_keys):
            self._names = {k: v for k, v in self._names.items() if k in active_keys}
        self._sys.append((ts, system.percent, system.used))
        found_leaks = sorted(
            (lk for n, s in present_series.items() if (lk := leak_check(n, s))),
            key=lambda x: -x.rate_per_h,
        )
        found_spikes = sorted(
            (sp for n, s in zero_series.items() if (sp := spike_check(n, s))),
            key=lambda x: -(x.now - x.before),
        )
        leaks = {lk.name: lk for lk in found_leaks}
        spikes = {sp.name: sp for sp in found_spikes}
        roles = roles_by_app(procs)
        rows = []
        for g in groups[: self.top]:
            key = g.name.lower()
            series = present_series.get(key, [])
            rate = slope_per_hour(series) if len(series) >= 6 and series[-1][0] - series[0][0] >= 120 else None
            rows.append({"name": g.name, "count": g.count, "rss": g.rss, "private": g.private,
                         "share": round(g.rss / system.total * 100, 1) if system.total else 0.0,
                         "per_hour": None if rate is None else int(rate), "system": g.system,
                         "leak": key in leaks, "spike": key in spikes, "age_s": int(ts - g.oldest),
                         "top_pid": g.top_pid, "roles": roles.get(key), "can_close": key not in NEVER_CLOSE})
        svc = services or {}
        proc_rows = [{"pid": p.pid, "name": p.name, "rss": p.rss, "private": p.private,
                      "services": svc.get(p.pid, [])[:4], "age_s": int(ts - p.create_time) if p.create_time else None}
                     for p in sorted(procs, key=lambda p: -p.rss)[:10]]
        accounted = _accounted_ram(procs)
        unowned = max(0, system.used - accounted)
        view = {
            "ts": ts, "total": system.total, "available": system.available, "used": system.used,
            "percent": system.percent, "swap_used": system.swap_used, "swap_total": system.swap_total,
            "commit_total": system.commit_total, "commit_limit": system.commit_limit,
            "commit_peak": system.commit_peak, "system_cache": system.system_cache,
            "handle_count": system.handle_count, "thread_count": system.thread_count,
            "nonpaged": system.nonpaged, "paged": system.paged, "unowned": unowned, "boot_time": system.boot_time,
            "groups": rows, "procs": proc_rows, "proc_count": len(procs),
            "leaks": [{"name": self._names.get(k, k), "per_hour": int(v.rate_per_h), "growth": v.growth,
                       "span_s": int(v.span_s), "now": v.now} for k, v in leaks.items()],
            "spikes": [{"name": self._names.get(k, k), "before": v.before, "now": v.now, "span_s": int(v.span_s)}
                       for k, v in spikes.items()],
            "history": [{"ts": t, "percent": pc, "used": u} for t, pc, u in self._sys],
            "startup": startup_ram(startup_items, self.all_groups) if startup_items else [],
            "session": session_drift(baseline, ts, unowned, system.nonpaged) if baseline else None,
        }
        self.latest = view
        return view

    def series(self, name: str) -> list[tuple[float, int]]:
        key = name.lower()
        return [(t, d[key]) for t, d in self._hist if key in d]

    def series_zero(self, name: str) -> list[tuple[float, int]]:
        key = name.lower()
        return [(t, d.get(key, 0)) for t, d in self._hist]

    def leaks(self) -> list[Leak]:
        present, _ = self._build_series()
        found = [lk for n, s in present.items() if (lk := leak_check(n, s))]
        return sorted(found, key=lambda lk: -lk.rate_per_h)

    def spikes(self) -> list[Spike]:
        _, zeroed = self._build_series()
        found = [sp for n, s in zeroed.items() if (sp := spike_check(n, s))]
        return sorted(found, key=lambda sp: -(sp.now - sp.before))


def session_drift(base: dict, ts: float, unowned: int, nonpaged: int) -> dict:
    """How far memory nobody owns, and the kernel's non-paged pool, moved since the baseline sample."""
    return {"since": base["ts"], "age_s": int(ts - base["ts"]), "unowned_delta": unowned - base["unowned"],
            "nonpaged_delta": (nonpaged - base["nonpaged"]) if nonpaged and base.get("nonpaged") else 0,
            "unowned": unowned, "nonpaged": nonpaged}


# ---- advice ----
def advise(snap: dict) -> list[dict]:
    """Plain-language findings, most useful first. `kind` is info | warn | bad."""
    out = []
    pct, total = snap["percent"], snap["total"]
    if pct >= 90:
        out.append({"kind": "bad", "text": f"RAM is {pct:.0f}% full: Windows is likely paging to disk and apps will stutter."})
    elif pct >= 80:
        out.append({"kind": "warn", "text": f"RAM is {pct:.0f}% full. Close something big before it starts paging."})
    lim = snap.get("commit_limit") or 0
    if lim and snap["commit_total"] / lim >= 0.85:
        out.append({"kind": "bad" if snap["commit_total"] / lim >= 0.95 else "warn",
                    "text": f"Commit charge is {snap['commit_total'] / GB:.1f} of {lim / GB:.1f} GB "
                            f"({snap['commit_total'] / lim:.0%}). Near 100% allocations fail even if RAM looks free: "
                            f"grow the page file or close the biggest app."})
    for lk in snap["leaks"]:
        out.append({"kind": "bad", "text": f"{lk['name']} grew {lk['growth'] // MB} MB in {lk['span_s'] // 60} min "
                                           f"(+{lk['per_hour'] // MB} MB/h) and never gave it back: restart it."})
    for sp in snap.get("spikes", []):
        out.append({"kind": "warn", "text": f"{sp['name']} jumped from {sp['before'] // MB} MB to {sp['now'] // MB} MB "
                                            f"in {max(1, sp['span_s'] // 60)} min."})
    apps = [g for g in snap["groups"] if not g["system"]]
    if apps and total and apps[0]["rss"] / total >= 0.25:
        g = apps[0]
        out.append({"kind": "warn", "text": f"{g['name']} holds {g['share']}% of all RAM across {g['count']} process(es)."})
    for g in apps:
        roles = g.get("roles")
        if not roles or g["count"] < 8:
            continue
        tabs = next((r for r in roles if r["role"] == "tab"), None)
        ext = next((r for r in roles if r["role"] == "extension"), None)
        bits = []
        if tabs:
            bits.append(f"{tabs['count']} tab processes ({tabs['rss'] // MB} MB)")
        if ext:
            bits.append(f"{ext['count']} extension processes ({ext['rss'] // MB} MB)")
        hint = " Shift+Esc opens the browser's own task manager that names each tab." if g["name"].lower() in BROWSERS else ""
        out.append({"kind": "info", "text": f"{g['name']}: " + ", ".join(bits or [f"{g['count']} processes"]) + "." + hint})
        break
    else:
        many = [g for g in apps if g["count"] >= 15]
        if many:
            out.append({"kind": "info", "text": f"{many[0]['name']} runs {many[0]['count']} processes (tabs, extensions or "
                                                f"helpers): closing unused ones frees the most."})
    for s in snap.get("startup", [])[:3]:
        if s["rss"] >= 300 * MB:
            out.append({"kind": "info", "text": f"{s['name']} starts with Windows and now holds {s['rss'] // MB} MB "
                                                f"(`yuma startup disable \"{s['key']}\"`)."})
    sess = snap.get("session")
    if sess and sess["age_s"] >= DRIFT_MIN_AGE_S:
        if sess["nonpaged_delta"] >= DRIFT_MIN_POOL:
            out.append({"kind": "warn", "text": f"Kernel non-paged pool grew {sess['nonpaged_delta'] // MB} MB since the first "
                                                f"sample ({sess['age_s'] // 3600} h): a driver is leaking. Only a reboot frees it."})
        elif sess["unowned_delta"] >= DRIFT_MIN_BYTES:
            out.append({"kind": "warn", "text": f"{sess['unowned_delta'] // MB} MB of memory no process owns appeared since "
                                                f"the first sample ({sess['age_s'] // 3600} h): kernel, drivers or cache. "
                                                f"A reboot resets it."})
    sys_total = sum(g["rss"] for g in snap["groups"] if g["system"])
    if total and sys_total / total >= 0.2:
        out.append({"kind": "info", "text": "Windows components use over 20% of RAM: check the svchost rows for the "
                                            "service names, Defender scans and indexing are common causes."})
    if snap["swap_total"] and snap["swap_used"] / snap["swap_total"] >= 0.6:
        out.append({"kind": "warn", "text": "Page file is over 60% used: RAM is too small for this workload."})
    # Zero-cost kernel handle-count and commit-peak alerts from GetPerformanceInfo
    handles = snap.get("handle_count") or 0
    if handles >= 300_000:
        out.append({"kind": "warn", "text": f"System has {handles:,} open kernel handles: an app or driver may be "
                                            f"leaking handles."})
    cpeak = snap.get("commit_peak") or 0
    clim = snap.get("commit_limit") or 0
    if clim and cpeak / clim >= 0.90 and (snap.get("commit_total") or 0) / clim < 0.85:
        out.append({"kind": "info", "text": f"Commit charge peaked at {cpeak / clim:.0%} since boot: avoid shrinking "
                                            f"the page file."})
    return out


# ---- closing apps (preview first; the caller decides whether to execute) ----
def protected_pids() -> set[int]:
    """This process and its ancestors: never close the terminal or tool that is running yuma."""
    import psutil

    pids = {os.getpid()}
    try:
        p = psutil.Process()
        for a in p.parents():
            pids.add(a.pid)
    except psutil.Error:
        pass
    return pids


def plan_close(procs: list[ProcMem], names: list[str], protect: set[int] | None = None) -> dict:
    """What closing every process of the given exe names would do. Nothing is touched here."""
    protect = protect or set()
    wanted = {n.lower() for n in names}
    targets, refused = [], []
    for n in sorted(wanted):
        mine = [p for p in procs if p.name.lower() == n]
        if not mine:
            refused.append({"name": n, "reason": "not running"})
        elif n in NEVER_CLOSE:
            refused.append({"name": n, "reason": "protected: closing it breaks Windows or this session"})
        elif any(p.pid in protect for p in mine):
            refused.append({"name": n, "reason": "runs yuma or the terminal that started it"})
        else:
            targets.append({"name": mine[0].name, "count": len(mine), "rss": sum(p.rss for p in mine),
                            "procs": mine})
    return {"targets": targets, "refused": refused, "rss": sum(t["rss"] for t in targets)}


def baseline_for(store, procs: list[ProcMem], system: SysMem, now: float) -> dict | None:
    """Memory baseline of this boot: the first sample ever taken after it. Saved once, then only read."""
    boot = int(system.boot_time or 0)
    if not boot:
        return None
    base = store.mem_boot_get(boot)
    if base is None:
        # Handle ±5s psutil.boot_time() jitter across ticks without resetting session drift.
        for delta in (-1, 1, -2, 2, -3, 3, -4, 4, -5, 5):
            base = store.mem_boot_get(boot + delta)
            if base is not None:
                return base
        unowned = max(0, system.used - _accounted_ram(procs))
        store.mem_boot_set(boot, now, system.used, unowned, system.nonpaged, system.paged, system.commit_total)
        base = store.mem_boot_get(boot)
    return base
