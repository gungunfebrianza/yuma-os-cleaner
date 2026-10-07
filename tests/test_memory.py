"""Memory monitor: grouping, leak detection, advice, and the live status/page wiring."""
import json
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from yuma.memory import (GB, MB, MemTracker, ProcMem, SysMem, advise, group_procs, leak_check, slope_per_hour)  # noqa: E402
from yuma.policy import Policy  # noqa: E402
from yuma.serve import LiveState, make_server  # noqa: E402
from yuma.snapshot import Snapshot  # noqa: E402
from yuma.store import Store  # noqa: E402
from test_serve import get  # noqa: E402


def test_groups_sum_per_exe_and_flag_system():
    g = group_procs([ProcMem(1, "chrome.exe", 300 * MB), ProcMem(2, "Chrome.exe", 500 * MB),
                     ProcMem(3, "svchost.exe", 900 * MB), ProcMem(4, "code.exe", 100 * MB)])
    assert [x.name.lower() for x in g] == ["svchost.exe", "chrome.exe", "code.exe"]
    chrome = g[1]
    assert chrome.count == 2 and chrome.rss == 800 * MB and chrome.top_pid == 2
    assert g[0].system and not chrome.system


def test_slope():
    s = [(i * 60.0, 100 * MB + i * MB) for i in range(10)]  # 1 MB/min = 60 MB/h
    assert slope_per_hour(s) == pytest.approx(60 * MB, rel=0.01)
    assert slope_per_hour([(0, 1)]) == 0.0


def _series(step, n=30, dt=60.0, base=200 * MB):
    return [(i * dt, base + i * step) for i in range(n)]


def test_leak_needs_steady_climb():
    assert leak_check("a", _series(5 * MB)).rate_per_h == pytest.approx(300 * MB, rel=0.01)
    assert leak_check("a", _series(0)) is None, "flat is fine"
    assert leak_check("a", _series(5 * MB, n=10)) is None, "too few samples"
    assert leak_check("a", _series(5 * MB, n=30, dt=10.0)) is None, "too short a span"
    noisy = [(i * 60.0, 500 * MB + (300 * MB if i % 2 else 0)) for i in range(30)]
    assert leak_check("a", noisy) is None, "sawtooth is cache churn, not a leak"
    assert leak_check("a", _series(MB // 10)) is None, "slow drift under the rate floor"


def _sys(pct=50.0):
    return SysMem(16 * GB, int(16 * GB * (1 - pct / 100)), pct, 1 * GB, 4 * GB)


def test_tracker_detects_leak_and_trend():
    tr = MemTracker()
    t0 = 1_000_000.0
    for i in range(30):
        procs = [ProcMem(1, "leaky.exe", 300 * MB + i * 8 * MB), ProcMem(2, "calm.exe", 400 * MB)]
        view = tr.add(t0 + i * 30, procs, _sys())
    assert [lk["name"] for lk in view["leaks"]] == ["leaky.exe"]
    leaky = next(g for g in view["groups"] if g["name"] == "leaky.exe")
    assert leaky["leak"] and leaky["per_hour"] > 100 * MB
    calm = next(g for g in view["groups"] if g["name"] == "calm.exe")
    assert not calm["leak"] and abs(calm["per_hour"]) < MB
    assert any("leaky.exe" in a["text"] for a in advise(view))


def test_advice_pressure_and_dominant_app():
    tr = MemTracker()
    procs = [ProcMem(i, "chrome.exe", 400 * MB) for i in range(20)]
    view = tr.add(time.time(), procs, _sys(93.0))
    found = advise(view)
    texts = " ".join(a["text"] for a in found)
    assert "bad" in {a["kind"] for a in found}
    assert "93%" in texts and "chrome.exe" in texts and "20 processes" in texts


def _snap(roots=None, full=True, excludes=None, workers=8, now=None):
    return Snapshot(ts=now if now is not None else time.time(), full=False, free_bytes=GB, disk_bytes=2 * GB)


@pytest.fixture
def live(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    calls = {"n": 0}

    def mem():
        calls["n"] += 1
        return ([ProcMem(10, "hog.exe", 5 * GB), ProcMem(11, "svchost.exe", 600 * MB)], _sys(95.0),
                {11: ["Windows Update"]})

    state = LiveState(Policy(), roots=[str(tmp_path)], interval=1, snapshot_fn=_snap, procs_fn=lambda: [],
                      store_factory=lambda: Store(tmp_path / "live.db"), memory_fn=mem)
    t0 = time.time() - 600
    for i in range(3):
        state.sample_once(now=t0 + i * 60)
    srv = make_server(state, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield state, srv.server_address[1], calls, tmp_path
    state.stop.set()
    srv.shutdown()
    srv.server_close()


def test_status_has_memory_and_page_renders_it(live):
    _state, port, calls, _ = live
    m = json.loads(get(port, "/api/status")[1])["memory"]
    assert m["percent"] == 95.0 and m["groups"][0]["name"] == "hog.exe"
    assert m["procs"][1]["services"] == ["Windows Update"]
    assert m["advice"] and calls["n"] == 3, "one memory sample per MEM_EVERY_S (30 s); samples here are 60 s apart"
    body = get(port, "/")[1]
    assert b"renderMem" in body and b"innerHTML" not in body


def test_pressure_alert_logged_once_per_cooldown(live):
    state, _port, _calls, tmp = live
    t = time.time()
    state.sample_once(now=t)
    state.sample_once(now=t + 60)
    store = Store(tmp / "live.db")
    try:
        ev = store.events(kind="mem-pressure")
    finally:
        store.close()
    assert len(ev) == 1 and "95%" in ev[0]["message"] and "hog.exe" in ev[0]["message"]


def test_memory_failure_is_reported_not_fatal(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))

    def boom():
        raise RuntimeError("no psutil")

    state = LiveState(Policy(), roots=[str(tmp_path)], snapshot_fn=_snap, procs_fn=lambda: [],
                      store_factory=lambda: Store(tmp_path / "live.db"), memory_fn=boom)
    state.sample_once()
    st = state.status()
    assert st["memory"] is None and "memory scan failed" in st["error"]
