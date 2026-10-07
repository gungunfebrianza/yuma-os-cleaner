"""Memory monitor, second layer: roles, spikes, kernel drift, commit, startup join, close-apps, alerts, health, report."""
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from yuma.health import compute_health  # noqa: E402
from yuma.memory import (GB, MB, NEVER_CLOSE, MemTracker, ProcMem, SysMem, advise, plan_close, ram_by_exe, role_of,  # noqa: E402
                         roles_by_app, session_drift, spike_check, startup_ram)
from yuma.policy import Policy  # noqa: E402
from yuma.report import collect_report, memory_summary, render_report  # noqa: E402
from yuma.serve import LiveState, make_server, startup_view  # noqa: E402
from yuma.snapshot import Snapshot  # noqa: E402
from yuma.startup import StartupItem  # noqa: E402
from yuma.store import Store  # noqa: E402
from test_serve import get  # noqa: E402


def _sys(pct=50.0):
    return SysMem(16 * GB, int(16 * GB * (1 - pct / 100)), pct, 1 * GB, 4 * GB)


def _snap(roots=None, full=True, excludes=None, workers=8, now=None):
    return Snapshot(ts=now if now is not None else time.time(), full=False, free_bytes=GB, disk_bytes=2 * GB)


def _item(key, name, target, enabled=True, source="run"):
    return StartupItem(key=key, name=name, source=source, scope="user", location="x", command=target, target=target,
                       enabled=enabled)


def _live(tmp_path, **kw):
    kw.setdefault("memory_fn", lambda: ([], _sys(), {}))
    return LiveState(Policy(), roots=[str(tmp_path)], snapshot_fn=_snap, procs_fn=lambda: [],
                     store_factory=lambda: Store(tmp_path / "live.db"), **kw)


# ---- 1. browser roles
def test_roles_from_chromium_flags():
    assert role_of(["chrome.exe", "--type=renderer", "--extension-process"]) == "extension"
    assert role_of(["chrome.exe", "--type=renderer"]) == "tab"
    assert role_of(["chrome.exe", "--type=gpu-process"]) == "gpu"
    assert role_of(["chrome.exe", "--type=utility", "--utility-sub-type=network.mojom.NetworkService"]) == "utility:NetworkService"
    assert role_of(["chrome.exe"]) == "browser"
    procs = [ProcMem(1, "chrome.exe", 100 * MB, cmdline=["chrome.exe"]),
             ProcMem(2, "chrome.exe", 500 * MB, cmdline=["chrome.exe", "--type=renderer"]),
             ProcMem(3, "chrome.exe", 300 * MB, cmdline=["chrome.exe", "--type=renderer"]),
             ProcMem(4, "notepad.exe", 10 * MB, cmdline=["notepad.exe"])]
    roles = roles_by_app(procs)
    assert "notepad.exe" not in roles, "apps without --type flags have no roles"
    assert roles["chrome.exe"][0] == {"role": "tab", "count": 2, "rss": 800 * MB}


def test_browser_advice_names_tabs_and_task_manager():
    procs = [ProcMem(i, "chrome.exe", 300 * MB, cmdline=["chrome.exe", "--type=renderer"]) for i in range(9)]
    view = MemTracker().add(1.0, procs, _sys())
    text = " ".join(a["text"] for a in advise(view))
    assert "9 tab processes" in text and "Shift+Esc" in text


# ---- 5. spikes
def test_spike_counts_fresh_heavy_app():
    sp = spike_check("game.exe", [(i * 30.0, 0) for i in range(5)] + [(150.0, 3 * GB)])
    assert sp and sp.now == 3 * GB and sp.before == 0
    assert spike_check("a", [(i * 30.0, 2 * GB) for i in range(6)]) is None, "steady big app is not a spike"
    assert spike_check("a", [(0.0, 100 * MB), (30.0, 100 * MB), (60.0, 500 * MB)]) is None, "under the 1 GB floor"
    assert spike_check("a", [(0.0, 0), (1.0, 3 * GB), (2.0, 3 * GB)]) is None, "needs a minute of history"


def test_tracker_flags_spike_and_advice_mentions_it():
    tr = MemTracker()
    t0 = 1_000_000.0
    for i in range(6):
        tr.add(t0 + i * 30, [ProcMem(1, "calm.exe", 100 * MB)], _sys())
    view = tr.add(t0 + 180, [ProcMem(1, "calm.exe", 100 * MB), ProcMem(2, "game.exe", 3 * GB)], _sys())
    assert [s["name"] for s in view["spikes"]] == ["game.exe"]
    assert any("game.exe" in a["text"] and "jumped" in a["text"] for a in advise(view))


# ---- 7. session drift, 8. commit
def test_session_drift_and_advice():
    base = {"ts": 0.0, "unowned": 2 * GB, "nonpaged": 400 * MB}
    d = session_drift(base, 4 * 3600.0, 4 * GB, 900 * MB)
    assert d["unowned_delta"] == 2 * GB and d["nonpaged_delta"] == 500 * MB and d["age_s"] == 4 * 3600
    tr = MemTracker()
    view = tr.add(4 * 3600.0, [ProcMem(1, "a.exe", 1 * GB)], SysMem(16 * GB, 8 * GB, 50.0, 0, 0, 1.0, nonpaged=900 * MB),
                  baseline=base)
    text = " ".join(a["text"] for a in advise(view))
    assert "non-paged pool grew 500 MB" in text and "reboot" in text
    young = tr.add(600.0, [ProcMem(1, "a.exe", 1 * GB)], _sys(), baseline={"ts": 0.0, "unowned": 0, "nonpaged": 0})
    assert not any("reboot" in a["text"] for a in advise(young)), "too soon to call drift"


def test_baseline_is_saved_once_per_boot(tmp_path):
    from yuma.memory import baseline_for
    store = Store(tmp_path / "b.db")
    try:
        s1 = SysMem(16 * GB, 8 * GB, 50.0, 0, 0, boot_time=5000.4, nonpaged=100 * MB)
        first = baseline_for(store, [ProcMem(1, "a.exe", 2 * GB)], s1, 10.0)
        s2 = SysMem(16 * GB, 4 * GB, 75.0, 0, 0, boot_time=5000.4, nonpaged=900 * MB)
        again = baseline_for(store, [ProcMem(1, "a.exe", 3 * GB)], s2, 99.0)
        assert first == again and again["ts"] == 10.0 and again["unowned"] == 6 * GB and again["nonpaged"] == 100 * MB
        assert baseline_for(store, [], SysMem(1, 1, 1.0), 1.0) is None, "no boot time, no baseline"
    finally:
        store.close()


def test_commit_charge_advice():
    s = SysMem(16 * GB, 8 * GB, 50.0, 0, 0, 1.0, commit_total=int(19.5 * GB), commit_limit=20 * GB)
    adv = advise(MemTracker().add(1.0, [ProcMem(1, "a.exe", 1 * GB)], s))
    assert adv[0]["kind"] == "bad" and "Commit charge" in adv[0]["text"]


# ---- 6. startup join
def test_startup_join_matches_by_exe_name():
    items = [_item("k1", "Teams", r"C:\Apps\Teams.exe"), _item("k2", "Off", r"C:\Apps\off.exe", enabled=False),
             _item("k3", "Svc", r"C:\Windows\svchost.exe", source="service"), _item("k4", "Idle", r"C:\Apps\idle.exe")]
    groups = {"teams.exe": ("Teams.exe", 6, 700 * MB), "off.exe": ("off.exe", 1, GB),
              "svchost.exe": ("svchost.exe", 70, GB)}
    rows = startup_ram(items, groups)
    assert [r["name"] for r in rows] == ["Teams"] and rows[0]["rss"] == 700 * MB and rows[0]["count"] == 6
    assert ram_by_exe(items, groups)["k1"] == (700 * MB, 6) and "k4" not in ram_by_exe(items, groups)
    view = MemTracker().add(1.0, [ProcMem(1, "Teams.exe", 700 * MB)], _sys(), startup_items=items)
    assert any("Teams" in a["text"] and "starts with Windows" in a["text"] for a in advise(view))


def test_startup_view_includes_ram(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    items = [_item("k1", "Teams", r"C:\Apps\Teams.exe")]
    state = _live(tmp_path, startup_fn=lambda st: items,
                  memory_fn=lambda: ([ProcMem(1, "Teams.exe", 700 * MB), ProcMem(2, "Teams.exe", 100 * MB)], _sys(), {}))
    state.sample_once()
    row = startup_view(state)["items"][0]
    assert row["ram"] == 800 * MB and row["ram_procs"] == 2


# ---- 2. close apps
def test_plan_close_refuses_protected_and_own_tree():
    procs = [ProcMem(1, "chrome.exe", GB), ProcMem(2, "chrome.exe", GB), ProcMem(3, "explorer.exe", GB),
             ProcMem(4, "python.exe", GB), ProcMem(5, "Code.exe", GB), ProcMem(6, "svchost.exe", GB)]
    plan = plan_close(procs, ["Chrome.exe", "explorer.exe", "python.exe", "svchost.exe", "ghost.exe"], protect={5})
    assert [t["name"] for t in plan["targets"]] == ["chrome.exe"] and plan["rss"] == 2 * GB
    reasons = {r["name"]: r["reason"] for r in plan["refused"]}
    assert set(reasons) == {"explorer.exe", "python.exe", "svchost.exe", "ghost.exe"}
    assert "not running" in reasons["ghost.exe"]
    assert plan_close(procs, ["code.exe"], protect={5})["refused"][0]["reason"].startswith("runs yuma")
    assert "claude.exe" in NEVER_CLOSE


def _post(port, token, body, path="/api/mem/free"):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "X-Yuma-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


@pytest.fixture
def changer(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    killed = []
    procs = [ProcMem(10, "hog.exe", 5 * GB, create_time=1.0), ProcMem(11, "hog.exe", GB, create_time=2.0),
             ProcMem(12, "explorer.exe", GB)]
    state = _live(tmp_path, allow_changes=True, memory_fn=lambda: (procs, _sys(), {}),
                  kill_fn=lambda ps: killed.append([p.pid for p in ps]) or len(ps), protect_fn=lambda: set())
    srv = make_server(state, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield state, srv, killed, tmp_path
    state.stop.set()
    srv.shutdown()
    srv.server_close()


def test_free_previews_by_default_and_kills_only_on_execute(changer):
    _state, srv, killed, tmp = changer
    port = srv.server_address[1]
    code, d = _post(port, srv.token, {"names": ["hog.exe", "explorer.exe"]})
    assert code == 200 and d["dry_run"] and d["targets"] == [{"name": "hog.exe", "count": 2, "rss": 6 * GB}]
    assert d["refused"][0]["name"] == "explorer.exe" and killed == []
    code, d = _post(port, srv.token, {"names": ["hog.exe"], "execute": True})
    assert code == 200 and d["closed"][0]["closed"] == 2 and killed == [[10, 11]]
    store = Store(tmp / "live.db")
    try:
        assert "closed hog.exe" in store.events(kind="mem-free")[0]["message"]
    finally:
        store.close()


def test_free_needs_token_changes_flag_and_valid_body(changer, tmp_path):
    _state, srv, killed, _ = changer
    port = srv.server_address[1]
    assert _post(port, "wrong", {"names": ["hog.exe"], "execute": True})[0] == 403
    assert _post(port, srv.token, {"names": []})[0] == 400
    assert _post(port, srv.token, {"names": ["a"] * 21})[0] == 400
    assert _post(port, srv.token, {"names": [1]})[0] == 400
    assert _post(port, srv.token, {"names": ["x"]}, path="/api/mem/nope")[0] == 404
    assert killed == []
    ro = _live(tmp_path)
    ro_srv = make_server(ro, "127.0.0.1", 0)
    threading.Thread(target=ro_srv.serve_forever, daemon=True).start()
    try:
        assert _post(ro_srv.server_address[1], ro_srv.token, {"names": ["hog.exe"], "execute": True})[0] == 405
    finally:
        ro_srv.shutdown()
        ro_srv.server_close()


def test_live_page_carries_token_and_changes_flag(changer):
    _state, srv, _k, _ = changer
    body = get(srv.server_address[1], "/")[1].decode()
    assert f'TOKEN="{srv.token}"' in body and 'CHANGES="1"==="1"' in body and "__TOKEN__" not in body
    assert "innerHTML" not in body


# ---- 5. toasts
def test_spike_and_commit_alerts_notify_once(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    sent, seq = [], {"n": 0}

    def mem():
        seq["n"] += 1
        procs = [ProcMem(1, "calm.exe", 100 * MB)]
        if seq["n"] >= 5:
            procs.append(ProcMem(2, "game.exe", 3 * GB))
        return procs, SysMem(16 * GB, 8 * GB, 50.0, 0, 0, 1.0, commit_total=int(19.8 * GB), commit_limit=20 * GB), {}

    state = _live(tmp_path, memory_fn=mem, notify=lambda title, body: sent.append(body))
    t0 = time.time() - 3600
    for i in range(8):
        state.sample_once(now=t0 + i * 40)
    time.sleep(0.3)  # toasts go out on a thread
    assert sum("game.exe" in m for m in sent) == 1 and sum("Commit charge" in m for m in sent) == 1


# ---- 3. health
def test_health_memory_part():
    pol, now = Policy(), time.time()
    none = compute_health(pol, [], 0, [], now)
    assert next(p for p in none.parts if p.name == "memory").detail == "not sampled" and none.score == 100
    assert sum(p.max_penalty for p in none.parts) == 100
    assert compute_health(pol, [], 0, [], now, memory={"percent": 60.0, "leaks": [], "spikes": []}).score == 100
    bad = compute_health(pol, [], 0, [], now, memory={"percent": 97.0, "leaks": [{}], "spikes": [{}],
                                                      "commit_total": 19 * GB, "commit_limit": 20 * GB})
    part = next(p for p in bad.parts if p.name == "memory")
    assert part.penalty == 15 and bad.score == 85 and "2 leak/spike" in part.detail


# ---- 4. report
def test_hourly_history_feeds_report(tmp_path):
    store = Store(tmp_path / "h.db")
    try:
        base = (int(time.time() // 86400) - 3) * 86400
        for hour in range(24):
            for k in range(3):
                pct = 40.0 + (30.0 if hour == 14 else 0.0)
                store.mem_hourly_add(base + hour * 3600 + k * 600, pct, 8 * GB, 0.5,
                                     {"chrome.exe": 6 * GB if hour == 14 else 2 * GB, "code.exe": GB})
        sysrows, _apps = store.mem_hourly(base)
        assert len(sysrows) == 24 and sysrows[0]["n"] == 3 and sysrows[0]["avg"] == pytest.approx(40.0)
        m = memory_summary(store, base)
        assert m["hours"] == 24 and m["apps"][0]["name"] == "chrome.exe"
        assert m["apps"][0]["busiest"] == time.localtime(base + 14 * 3600).tm_hour
        assert m["insights"][0].startswith("RAM is fullest around") and "peaks around" in m["insights"][1]
        data = collect_report(store, Policy(), days=7, now=base + 5 * 86400, lookup_owners=False)
        assert data.memory["hours"] == 24
        page = render_report(data)
        assert "RAM by hour of day" in page and "chrome.exe" in page
    finally:
        store.close()


def test_report_without_memory_history_says_so(tmp_path):
    store = Store(tmp_path / "e.db")
    try:
        page = render_report(collect_report(store, Policy(), days=7, lookup_owners=False))
    finally:
        store.close()
    assert "No RAM history yet" in page


def test_live_sampling_writes_hourly_history(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    state = _live(tmp_path, memory_fn=lambda: ([ProcMem(1, "hog.exe", 5 * GB)], _sys(70.0), {}))
    state.sample_once(now=time.time())
    store = Store(tmp_path / "live.db")
    try:
        sysrows, apps = store.mem_hourly(time.time() - 7200)
    finally:
        store.close()
    assert sysrows[0]["avg"] == pytest.approx(70.0) and apps[0]["name"] == "hog.exe"
