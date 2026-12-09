"""Startup apps: scanning, reversible toggles, undo, profiles, new-entry alerts, usage, dashboard API.

Everything runs against an in-memory FakeBackend: no test touches the real registry, tasks or services.
"""
import json
import threading
import time
import urllib.error
import urllib.request

import pytest

from yuma import startup as su
from yuma.health import compute_health
from yuma.policy import Policy
from yuma.serve import LiveState, make_server, startup_action
from yuma.startup_ops import (attach_usage, detect_new, load_profiles, plan_profile, apply_profile, save_profile,
                              scan_with_history, startup_alerts, suggestions, toggle, undo, update_usage)
from yuma.store import Store
from yuma.watch import tick

RUN = su.CV + r"\Run"
APPR_RUN = su.APPROVED + r"\Run"
SVC = r"SYSTEM\CurrentControlSet\Services"


class FakeBackend:
    def __init__(self, admin=True):
        self.reg: dict[tuple, dict] = {}
        self.files: dict[str, tuple] = {}  # path -> (mtime, size)
        self.dirs: dict[str, list[str]] = {}
        self.svc: list[dict] = []
        self.tasks: list[dict] = []
        self.sigs: dict[str, dict] = {}
        self.calls: list = []
        self.admin = admin
        self.envmap = {"APPDATA": r"C:\Users\u\AppData\Roaming", "PROGRAMDATA": r"C:\ProgramData",
                       "USERNAME": "u", "SystemRoot": r"C:\Windows"}

    # registry
    def put(self, hive, path, name, data, view=0):
        self.reg.setdefault((hive, path.lower(), view), {})[name] = data

    def reg_values(self, hive, path, view=0):
        return list(self.reg.get((hive, path.lower(), view), {}).items())

    def reg_subkeys(self, hive, path, view=0):
        pre = path.lower() + "\\"
        out = set()
        for (h, p, v) in self.reg:
            if h == hive and v == view and p.startswith(pre):
                out.add(p[len(pre):].split("\\")[0])
        orig = {k.lower(): k for (h, p, v) in self.reg for k in [p.rsplit("\\", 1)[-1]]}
        return [orig.get(o, o) for o in sorted(out)]

    def reg_value(self, hive, path, name, view=0):
        return self.reg.get((hive, path.lower(), view), {}).get(name)

    def reg_set(self, hive, path, name, data, kind, view=0):
        self.calls.append(("reg_set", hive, path, name, kind))
        self.put(hive, path, name, data, view)

    def env(self, name):
        return self.envmap.get(name, "")

    def listdir(self, path):
        return self.dirs.get(path, [])

    def exists(self, path):
        return path in self.files

    def mtime_size(self, path):
        return self.files.get(path)

    def resolve_lnk(self, path):
        return path

    def current_user(self):
        return "u"

    def is_admin(self):
        return self.admin

    def services(self):
        return list(self.svc)

    def sc(self, *args):
        self.calls.append(("sc", args))
        name, mode = args[1], args[3]
        for s in self.svc:
            if s["name"] == name:
                s["start"] = {"disabled": 4, "auto": 2, "demand": 3, "delayed-auto": 2}[mode]
                s["delayed"] = mode == "delayed-auto"
        return True, "ok"

    def powershell(self, script, env=None, timeout=90):
        if "Get-AuthenticodeSignature" in script:
            paths = json.loads(env["YUMA_PATHS"])
            return json.dumps([{"Path": p, **self.sigs.get(p.lower(), {"Status": "NotSigned", "Subject": ""})}
                               for p in paths])
        if "Get-WinEvent" in script:
            return "[]"
        if "Get-ScheduledTask" in script and "Enable-" not in script and "Disable-" not in script:
            return json.dumps(self.tasks)
        self.calls.append(("ps", script, dict(env or {})))
        for t in self.tasks:
            if t["Name"] == env["YUMA_TN"]:
                t["State"] = "Ready" if "Enable-ScheduledTask" in script else "Disabled"
        return ""


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.setattr(su, "running_stats", lambda: {})


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "t.db")
    yield s
    s.close()


@pytest.fixture
def be():
    b = FakeBackend()
    onedrive = r"C:\Users\u\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
    b.put("HKCU", RUN, "OneDrive", f'"{onedrive}" /background')
    b.put("HKCU", RUN, "Weird", r'"C:\Users\u\AppData\Local\Temp\x\evil.exe"')
    b.put("HKCU", RUN, "Gone", r'"C:\Nope\gone.exe"')
    b.put("HKCU", RUN, "SecurityHealth", r'"C:\Windows\system32\SecurityHealthSystray.exe"')
    b.put("HKLM", RUN, "VendorTool", r'"C:\Program Files\Vendor\tool.exe" --tray', view=64)
    b.put("HKLM", RUN, "LegacyApp", r'"C:\Program Files (x86)\Legacy\legacy.exe"', view=32)
    for path in (onedrive, r"C:\Users\u\AppData\Local\Temp\x\evil.exe", r"C:\Windows\system32\SecurityHealthSystray.exe",
                 r"C:\Program Files\Vendor\tool.exe", r"C:\Program Files (x86)\Legacy\legacy.exe"):
        b.files[path] = (1000.0, 5000)
    b.sigs[onedrive.lower()] = {"Status": "Valid", "Subject": 'CN="Microsoft Corporation", O=Microsoft'}
    b.dirs[r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"] = ["desktop.ini", "Tool.lnk"]
    b.files[r"C:\Users\u\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Tool.lnk"] = (1.0, 1)
    return b


def by_key(items):
    return {i.key: i for i in items}


# ---- parsing and low-level state ----
def test_parse_target_forms():
    env = {"SystemRoot": r"C:\Windows"}.get
    assert su.parse_target(r'"C:\A B\x.exe" -s', env) == r"C:\A B\x.exe"
    assert su.parse_target(r"C:\Program Files\App\app.exe /silent", env) == r"C:\Program Files\App\app.exe"
    assert su.parse_target(r"%SystemRoot%\system32\userinit.exe,", env) == r"C:\Windows\system32\userinit.exe"
    assert su.parse_target("", env) == ""


def test_approved_flag_semantics():
    assert su.approved_enabled(None) and su.approved_enabled(b"\x02\x00\x00\x00" + b"\0" * 8)
    assert su.approved_enabled(b"\x06\x00\x00\x00" + b"\0" * 8)
    assert not su.approved_enabled(b"\x03\x00\x00\x00" + b"\1" * 8)


# ---- scanning ----
def test_scan_collects_all_sources_and_enriches(be):
    be.put("HKLM", su.WINLOGON, "Shell", "explorer.exe")
    be.put("HKLM", su.WINLOGON, "Userinit", r"C:\Windows\system32\userinit.exe,")
    be.put("HKLM", su.IFEO + r"\notepad.exe", "Debugger", r"C:\evil\dbg.exe")
    be.files[r"C:\Windows\system32\userinit.exe"] = (1.0, 1)
    items = by_key(su.scan(be))
    od = items["run|user|onedrive"]
    assert od.enabled and od.publisher == "Microsoft Corporation" and od.signed and od.verdict == "optional"
    assert od.category == "cloud" and od.needs_admin is False
    assert items["run|machine|vendortool"].needs_admin
    assert "run32|machine|legacyapp" in items, "32-bit HKLM Run view is scanned"
    assert items["folder|user|tool.lnk"].source == "folder" and "folder|user|desktop.ini" not in items
    assert items["run|user|gone"].dead and "missing" in items["run|user|gone"].note
    assert any("unsigned" in f or "temp" in f for f in items["run|user|weird"].suspicious)
    assert items["run|user|securityhealth"].protected and items["run|user|securityhealth"].verdict == "keep"
    assert not items["winlogon|machine|shell"].suspicious and not items["winlogon|machine|userinit"].suspicious
    assert items["winlogon|machine|userinit"].dead is False, "trailing comma must not break the path"
    ifeo = items["ifeo|machine|notepad.exe"]
    assert ifeo.suspicious and not ifeo.can_toggle and ifeo.protected


def test_disabled_state_is_read_from_startup_approved(be):
    be.put("HKCU", APPR_RUN, "OneDrive", b"\x03\x00\x00\x00" + b"\1" * 8)
    assert not by_key(su.scan(be, deep=False))["run|user|onedrive"].enabled


def test_winlogon_modifications_are_flagged(be):
    be.put("HKLM", su.WINLOGON, "Shell", r"explorer.exe, C:\bad.exe")
    be.put("HKLM", su.WINLOGON, "Userinit", r"C:\Windows\system32\userinit.exe,C:\bad.exe")
    items = by_key(su.collect_persistence(be))
    assert items["winlogon|machine|shell"].suspicious and items["winlogon|machine|userinit"].suspicious


def test_services_only_third_party_autostart_plus_touched(be):
    be.svc = [
        {"name": "Vend", "display": "Vendor Svc", "binpath": r'"C:\Program Files\V\v.exe"', "start": 2,
         "delayed": False, "status": "running", "user": "LocalSystem"},
        {"name": "Win", "display": "Windows thing", "binpath": r"C:\Windows\System32\svchost.exe -k x", "start": 2,
         "delayed": False, "status": "running", "user": ""},
        {"name": "Manual", "display": "Manual", "binpath": r"C:\p\m.exe", "start": 3, "delayed": False,
         "status": "", "user": ""},
        {"name": "Off", "display": "Off by yuma", "binpath": r"C:\p\o.exe", "start": 4, "delayed": False,
         "status": "", "user": ""},
    ]
    keys = {i.key for i in su.collect_services(be, yuma_touched={"service|machine|off"})}
    assert keys == {"service|machine|vend", "service|machine|off"}
    assert {i.key for i in su.collect_services(be)} == {"service|machine|vend"}


def test_tasks_filter_system_and_split_scope(be):
    be.tasks = [
        {"Name": "Upd", "Path": "\\Vendor\\", "State": "Ready", "Exec": r"C:\v\u.exe", "Args": "/c", "User": "SYSTEM",
         "Trigger": "MSFT_TaskLogonTrigger"},
        {"Name": "Mine", "Path": "\\", "State": "Disabled", "Exec": r"C:\m.exe", "Args": "", "User": "PC\\u",
         "Trigger": "MSFT_TaskBootTrigger"},
        {"Name": "Sys", "Path": "\\Microsoft\\Windows\\Foo\\", "State": "Ready", "Exec": "x", "Args": "", "User": "SYSTEM",
         "Trigger": "MSFT_TaskLogonTrigger"},
    ]
    items = by_key(su.collect_tasks(be))
    assert set(items) == {"task|machine|\\vendor\\upd", "task|user|\\mine"}
    assert items["task|machine|\\vendor\\upd"].needs_admin and not items["task|user|\\mine"].enabled
    assert "task|machine|\\microsoft\\windows\\foo\\sys" in by_key(su.collect_tasks(be, include_system=True))


def test_uwp_tasks(be):
    base = su.UWP_BASE + r"\Pkg.App_abc\StartTask"
    be.put("HKCU", base, "State", 2)
    items = su.collect_uwp(be)
    assert len(items) == 1 and items[0].enabled and items[0].can_toggle
    su.set_state(be, items[0], False)
    assert be.reg_value("HKCU", base, "State") == 1


def test_duplicates_detected(be):
    be.put("HKCU", RUN, "OneDrive2", r'"C:\Users\u\AppData\Local\Microsoft\OneDrive\OneDrive.exe"')
    items = by_key(su.scan(be))
    assert items["run|user|onedrive"].duplicates == 1 and "also starts" in items["run|user|onedrive"].note


def test_impact_estimation():
    assert su.estimate_impact(1500, None) == ("high", 1500)
    assert su.estimate_impact(400, None)[0] == "medium"
    assert su.estimate_impact(None, {"rss": 500 * 1048576, "cpu_s": 1})[0] == "high"
    assert su.estimate_impact(None, {"rss": 10 * 1048576, "cpu_s": 0.1})[0] == "low"
    assert su.estimate_impact(None, None) == ("unknown", 0)


# ---- toggling ----
def test_toggle_run_item_is_reversible_and_deletes_nothing(be, store):
    it = by_key(su.scan(be, deep=False))["run|user|onedrive"]
    res = toggle(store, be, it, False)
    assert res.ok and res.status == "changed"
    assert "OneDrive" in dict(be.reg_values("HKCU", RUN)), "Run value must stay"
    assert not by_key(su.scan(be, deep=False))["run|user|onedrive"].enabled
    data = be.reg_value("HKCU", APPR_RUN, "OneDrive")
    assert data[0] == 3 and len(data) == 12
    again = toggle(store, be, by_key(su.scan(be, deep=False))["run|user|onedrive"], True)
    assert again.ok and by_key(su.scan(be, deep=False))["run|user|onedrive"].enabled


def test_noop_dry_run_protected_and_admin_guards(be, store):
    items = by_key(su.scan(be, deep=False))
    assert toggle(store, be, items["run|user|onedrive"], True).status == "noop"
    dr = toggle(store, be, items["run|user|onedrive"], False, dry_run=True)
    assert dr.status == "dry-run" and by_key(su.scan(be, deep=False))["run|user|onedrive"].enabled
    assert not any(c[0] == "reg_set" for c in be.calls)
    prot = toggle(store, be, items["run|user|securityhealth"], False)
    assert prot.status == "refused-protected" and not prot.ok
    forced = toggle(store, be, items["run|user|securityhealth"], False, force=True)
    assert forced.status == "changed", "CLI --force may override"
    nobody = FakeBackend(admin=False)
    nobody.reg = be.reg
    r = toggle(store, nobody, items["run|machine|vendortool"], False)
    assert r.status == "refused-admin"
    assert by_key(su.scan(be, deep=False))["run|machine|vendortool"].enabled
    assert toggle(store, be, su.StartupItem("x", "n", "winlogon", "machine", "l", can_toggle=False), False
                  ).status == "refused-unsupported"


def test_service_disable_then_enable_restores_original_start(be, store):
    be.svc = [{"name": "Vend", "display": "Vendor", "binpath": r'"C:\v.exe"', "start": 2, "delayed": True,
               "status": "", "user": ""}]
    it = su.collect_services(be)[0]
    assert toggle(store, be, it, False).ok and be.svc[0]["start"] == 4
    it2 = su.collect_services(be, store.startup_touched_services())[0]
    assert not it2.enabled
    assert toggle(store, be, it2, True).ok
    assert be.svc[0]["start"] == 2 and be.svc[0]["delayed"] is True, "delayed-auto must come back"


def test_task_toggle_uses_env_not_string_interpolation(be, store):
    be.tasks = [{"Name": "Mine'x", "Path": "\\", "State": "Ready", "Exec": r"C:\m.exe", "Args": "", "User": "PC\\u",
                 "Trigger": "MSFT_TaskLogonTrigger"}]
    it = su.collect_tasks(be)[0]
    assert toggle(store, be, it, False).ok
    script, env = next((c[1], c[2]) for c in be.calls if c[0] == "ps")
    assert "Mine" not in script and env["YUMA_TN"] == "Mine'x"
    assert be.tasks[0]["State"] == "Disabled"


def test_failed_toggle_is_logged_and_reported(be, store, monkeypatch):
    it = by_key(su.scan(be, deep=False))["run|user|onedrive"]
    monkeypatch.setattr(be, "reg_set", lambda *a, **k: (_ for _ in ()).throw(PermissionError("denied")))
    res = toggle(store, be, it, False)
    assert res.status == "error" and "denied" in res.message
    row = store.startup_log(1)[0]
    assert row["ok"] == 0 and "denied" in row["detail"]


def test_undo_reverts_newest_first_and_marks_done(be, store):
    items = by_key(su.scan(be, deep=False))
    toggle(store, be, items["run|user|onedrive"], False)
    toggle(store, be, items["run|user|weird"], False)
    res = undo(store, be, su.scan(be, deep=False), 1)
    assert res[0].ok and res[0].key == "run|user|weird"
    now = by_key(su.scan(be, deep=False))
    assert now["run|user|weird"].enabled and not now["run|user|onedrive"].enabled
    res2 = undo(store, be, su.scan(be, deep=False), 5)
    assert [r.key for r in res2] == ["run|user|onedrive"], "already-undone entries are not offered again"
    assert undo(store, be, su.scan(be, deep=False)) == []


def test_undo_reports_vanished_entry(be, store):
    toggle(store, be, by_key(su.scan(be, deep=False))["run|user|onedrive"], False)
    be.reg.clear()
    res = undo(store, be, su.scan(be, deep=False))
    assert res[0].status == "missing"


# ---- profiles ----
def test_builtin_profiles_skip_protected_and_keep(be, store):
    items = su.scan(be, deep=False)
    keys = {i.key for i, want in plan_profile("minimal", items) if not want}
    assert "run|user|securityhealth" not in keys and "run|user|onedrive" in keys
    gaming = {i.key for i, _ in plan_profile("gaming", items)}
    assert "run|user|onedrive" in gaming, "cloud sync is a gaming-profile disable"


def test_custom_profile_roundtrip(be, store):
    items = su.scan(be, deep=False)
    save_profile("home", items)
    toggle(store, be, by_key(items)["run|user|onedrive"], False)
    plan = plan_profile("home", su.scan(be, deep=False))
    assert [(i.key, w) for i, w in plan] == [("run|user|onedrive", True)]
    res = apply_profile(store, be, su.scan(be, deep=False), "home")
    assert res[0].ok and by_key(su.scan(be, deep=False))["run|user|onedrive"].enabled
    assert "home" in load_profiles()
    with pytest.raises(KeyError):
        plan_profile("nope", items)


# ---- history: new entries, usage, suggestions ----
def test_new_entries_first_scan_seeds_then_alerts(be, store):
    now = time.time()
    assert detect_new(store, su.scan(be, deep=False), now) == [], "first scan only seeds the baseline"
    be.put("HKCU", RUN, "Fresh", r'"C:\Users\u\AppData\Local\Temp\fresh.exe"')
    new = detect_new(store, su.scan(be, deep=False), now + 60)
    assert [i.key for i in new] == ["run|user|fresh"]
    assert detect_new(store, su.scan(be, deep=False), now + 120) == [], "announced once"
    toasts = []
    msgs = startup_alerts(store, new, now, notify=lambda t, b: toasts.append((t, b)))
    assert "Fresh" in msgs[0] and toasts and store.events(kind="startup-new")


def test_usage_marks_unused_after_a_week(be, store):
    items = su.scan(be, deep=False)
    od = by_key(items)["run|user|onedrive"]
    t0 = 1_000_000.0
    procs = {od.target.lower(): {"pids": [10], "rss": 1, "cpu_s": 0}}
    for i in range(5):
        update_usage(store, items, t0 + i * 3600, procs, set())  # running, never a window
    attach_usage(store, items, t0 + 3 * 86400, min_days=7)
    assert by_key(items)["run|user|onedrive"].unused_days is None, "too early to judge"
    attach_usage(store, items, t0 + 9 * 86400, min_days=7)
    assert by_key(items)["run|user|onedrive"].unused_days >= 8
    update_usage(store, items, t0 + 9 * 86400, procs, {10})  # window seen
    fresh = su.scan(be, deep=False)
    attach_usage(store, fresh, t0 + 9 * 86400 + 60, min_days=7)
    assert by_key(fresh)["run|user|onedrive"].unused_days is None


def test_suggestions_rank_and_exclude_protected(be):
    items = su.scan(be)
    keys = [s["key"] for s in suggestions(items)]
    assert keys[0] == "run|user|gone" and "run|user|securityhealth" not in keys
    assert "run|user|weird" in keys, "unsigned-in-temp entry is suggested"


def test_scan_with_history_tracks_usage(be, store, monkeypatch):
    monkeypatch.setattr("yuma.startup_ops.visible_window_pids", lambda: set())
    scan_with_history(store, be)
    assert store.startup_usage_all(), "usage rows are written when tracking"
    store.db.execute("DELETE FROM startup_usage")
    scan_with_history(store, be, track=False)
    assert not store.startup_usage_all()


def test_health_has_startup_part_and_penalises_load():
    pol = Policy()
    now = time.time()
    base = compute_health(pol, [], 0, [], now)
    assert {p.name: p.max_penalty for p in base.parts}["startup"] == 10 and sum(p.max_penalty for p in base.parts) == 100
    heavy = compute_health(pol, [], 0, [], now, startup={"enabled": 20, "est_seconds": 25, "suspicious": 1, "high": 5})
    assert heavy.score == 90 and next(p for p in heavy.parts if p.name == "startup").penalty == 10
    light = compute_health(pol, [], 0, [], now, startup={"enabled": 3, "est_seconds": 1, "suspicious": 0, "high": 0})
    assert light.score == 100


def test_tick_alerts_on_new_startup_and_feeds_health(be, store, tmp_path):
    from yuma.snapshot import Snapshot
    pol = Policy()
    fn = lambda st: su.scan(be, deep=False)  # noqa: E731
    sent = []
    kw = dict(roots=[str(tmp_path)], procs_fn=lambda: [], idle_fn=lambda: 0, startup_fn=fn,
              notify=lambda t, b: sent.append(t), quarantine_base=tmp_path / "q")
    r1 = tick(pol, store, now=time.time(), **kw)
    assert r1.new_startup == [] and r1.health and any(p.name == "startup" for p in r1.health.parts)
    be.put("HKCU", RUN, "Sneaky", r'"C:\Users\u\AppData\Local\Temp\s.exe" -enc AAAA')
    r2 = tick(pol, store, now=time.time() + 900, **kw)
    assert len(r2.new_startup) == 1 and "Sneaky" in r2.new_startup[0] and "yuma: new startup app" in sent
    r3 = tick(Policy(startup_alerts=False), store, now=time.time() + 1800, **kw)
    assert r3.new_startup == []


def test_tick_survives_a_broken_startup_scan(store, tmp_path):
    def boom(st):
        raise RuntimeError("no powershell")
    rep = tick(Policy(), store, roots=[str(tmp_path)], procs_fn=lambda: [], idle_fn=lambda: 0, startup_fn=boom,
               quarantine_base=tmp_path / "q")
    assert any("startup scan failed" in s for s in rep.skipped)


# ---- dashboard API ----
@pytest.fixture
def api(be, tmp_path):
    def make(allow=True, admin=True):
        be.admin = admin
        state = LiveState(Policy(), roots=[str(tmp_path)], interval=1, procs_fn=lambda: [],
                          snapshot_fn=lambda *a, **k: None, store_factory=lambda: Store(tmp_path / "live.db"),
                          startup_fn=lambda st: su.scan(be, deep=False), backend=be, allow_changes=allow)
        srv = make_server(state, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append((state, srv))
        return state, srv
    servers: list = []
    yield make
    for state, srv in servers:
        state.stop.set()
        srv.shutdown()
        srv.server_close()


def http(srv, path, body=None, headers=None, method=None):
    port = srv.server_address[1]
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method or ("POST" if data else "GET"))
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"null") if "json" in r.headers.get("Content-Type", "") else r.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, json.loads(raw) if raw[:1] == b"{" else raw


def good(srv):
    return {"Content-Type": "application/json", "X-Yuma-Token": srv.token}


def test_api_view_lists_items_profiles_and_cost(api):
    state, srv = api()
    code, d = http(srv, "/api/startup")
    assert code == 200 and d["allow_changes"] and d["admin"]
    assert any(i["key"] == "run|user|onedrive" for i in d["items"]) and d["cost"]["enabled"] >= 4
    assert {p["name"] for p in d["profiles"]} >= {"minimal", "gaming", "work"} and d["suggestions"]
    code, page = http(srv, "/startup")
    assert code == 200 and srv.token.encode() in page and b'CHANGES="1"' in page


def test_api_toggle_with_token_changes_state_and_returns_view(api):
    state, srv = api()
    code, d = http(srv, "/api/startup/toggle", {"key": "run|user|onedrive", "enabled": False}, good(srv))
    assert code == 200 and d["results"][0]["status"] == "changed"
    assert next(i for i in d["view"]["items"] if i["key"] == "run|user|onedrive")["enabled"] is False
    assert d["view"]["log"][0]["action"] == "disable"
    code, u = http(srv, "/api/startup/undo", {"count": 1}, good(srv))
    assert code == 200 and next(i for i in u["view"]["items"] if i["key"] == "run|user|onedrive")["enabled"]


def test_api_rejects_missing_token_wrong_origin_and_bad_body(api):
    state, srv = api()
    body = {"key": "run|user|onedrive", "enabled": False}
    assert http(srv, "/api/startup/toggle", body, {"Content-Type": "application/json"})[0] == 403
    assert http(srv, "/api/startup/toggle", body, {**good(srv), "X-Yuma-Token": "nope"})[0] == 403
    assert http(srv, "/api/startup/toggle", body, {**good(srv), "Origin": "http://evil.example"})[0] == 403
    assert http(srv, "/api/startup/toggle", body, {"X-Yuma-Token": srv.token, "Content-Type": "text/plain"})[0] == 415
    assert http(srv, "/api/startup/toggle", {"key": 5, "enabled": "x"}, good(srv))[0] == 400
    assert http(srv, "/api/startup/bulk", {"changes": []}, good(srv))[0] == 400
    assert http(srv, "/api/startup/nope", {}, good(srv))[0] == 404
    assert http(srv, "/api/startup/toggle", body, {**good(srv), "Host": "evil.example"})[0] == 403
    assert by_key(state_items(state))["run|user|onedrive"].enabled, "nothing changed by any rejected call"


def state_items(state):
    return state.get_startup(refresh=True)


def test_api_read_only_by_default_keeps_405(api):
    state, srv = api(allow=False)
    assert http(srv, "/api/startup/toggle", {"key": "k", "enabled": False}, good(srv))[0] == 405
    assert http(srv, "/api/status", {}, method="POST")[0] == 405
    code, d = http(srv, "/api/startup")
    assert code == 200 and d["allow_changes"] is False
    assert b'CHANGES="0"' in http(srv, "/startup")[1]


def test_api_cannot_force_protected_and_respects_admin(api):
    state, srv = api()
    code, d = http(srv, "/api/startup/toggle", {"key": "run|user|securityhealth", "enabled": False, "force": True}, good(srv))
    assert d["results"][0]["status"] == "refused-protected", "no force from the web"
    state2, srv2 = api(admin=False)
    code, d = http(srv2, "/api/startup/toggle", {"key": "run|machine|vendortool", "enabled": False}, good(srv2))
    assert d["results"][0]["status"] == "refused-admin"


def test_api_bulk_dry_run_and_profiles(api):
    state, srv = api()
    changes = [{"key": "run|user|onedrive", "enabled": False}, {"key": "run|user|missing", "enabled": False}]
    code, d = http(srv, "/api/startup/bulk", {"changes": changes, "dry_run": True}, good(srv))
    assert [r["status"] for r in d["results"]] == ["dry-run", "missing"]
    assert by_key(state_items(state))["run|user|onedrive"].enabled, "dry run changes nothing"
    code, d = http(srv, "/api/startup/profile/apply", {"name": "minimal"}, good(srv))
    states = {i["key"]: i["enabled"] for i in d["view"]["items"]}
    assert states["run|user|onedrive"] is False and states["run|user|securityhealth"] is True
    assert http(srv, "/api/startup/profile/apply", {"name": "zzz"}, good(srv))[0] == 400
    assert http(srv, "/api/startup/profile/save", {"name": "minimal"}, good(srv))[0] == 400
    code, d = http(srv, "/api/startup/profile/save", {"name": "mine"}, good(srv))
    assert code == 200 and any(p["name"] == "mine" for p in d["view"]["profiles"])
    assert http(srv, "/api/startup/profile/delete", {"name": "mine"}, good(srv))[0] == 200


def test_startup_action_without_support_is_404(tmp_path):
    state = LiveState(Policy(), roots=[str(tmp_path)], store_factory=lambda: Store(tmp_path / "x.db"))
    assert startup_action(state, "toggle", {})[0] == 404 and state.get_startup() is None


def test_live_status_carries_startup_cost_into_health(api, tmp_path):
    state, srv = api()
    state.get_startup(refresh=True)
    assert state.startup_cost and state.status()["startup"]["enabled"] >= 4


def test_toggle_writes_its_undo_record_before_the_change(be, store, monkeypatch):
    """A crash between the change and its log row used to leave a change nothing could undo."""
    import yuma.startup_ops as ops

    it = by_key(su.scan(be, deep=False))["run|user|onedrive"]
    seen = []

    def failing_set_state(*_a, **_kw):
        seen.extend(e for e in store.startup_log(limit=5) if e["detail"] == "pending")
        raise RuntimeError("backend died")

    monkeypatch.setattr(ops, "set_state", failing_set_state)
    res = toggle(store, be, it, False)
    assert len(seen) == 1 and seen[0]["key"] == it.key  # the record existed while the change ran
    assert not res.ok
    row = store.startup_log(limit=1)[0]
    assert row["ok"] == 0 and row["detail"] == "backend died"
    assert not store.startup_log(undoable_only=True)
