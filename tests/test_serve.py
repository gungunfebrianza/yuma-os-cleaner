"""Tests for the live HTTP monitor: endpoints, read-only guarantee, host check, streaming, rates."""
import json
import threading
import time
import urllib.error
import urllib.request

import pytest

from yuma.policy import Policy
from yuma.serve import LiveState, make_server
from yuma.snapshot import FamilyStat, Snapshot
from yuma.store import Store

GB = 1024**3


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))


class FakeTemp:
    """Snapshot source whose webscout family gains 10 entries per call."""

    def __init__(self):
        self.n = 0

    def __call__(self, roots=None, full=True, excludes=None, workers=8, now=None):
        self.n += 10
        s = Snapshot(ts=now if now is not None else time.time(), full=False, free_bytes=40 * GB, disk_bytes=100 * GB)
        s.families["webscout-#"] = FamilyStat("webscout-#", entries=self.n, newest=s.ts, sample="webscout-1")
        s.families["<script>-#"] = FamilyStat("<script>-#", entries=3, newest=s.ts, sample="x")
        return s


@pytest.fixture
def live(tmp_path):
    state = LiveState(Policy(), roots=[str(tmp_path)], interval=1, snapshot_fn=FakeTemp(),
                      procs_fn=lambda: [], store_factory=lambda: Store(tmp_path / "live.db"))
    t0 = time.time() - 60
    for i in range(4):
        state.sample_once(now=t0 + i * 20)
    srv = make_server(state, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield state, srv.server_address[1]
    state.stop.set()
    srv.shutdown()
    srv.server_close()


def get(port, path, host=None, method="GET"):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method)
    if host:
        req.add_header("Host", host)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


def test_status_reports_live_rate_and_health(live):
    _state, port = live
    code, body, hdr = get(port, "/api/status")
    d = json.loads(body)
    assert code == 200 and hdr["Content-Type"] == "application/json"
    assert d["temp"]["entries"] == 43 and d["temp"]["free_bytes"] == 40 * GB
    top = next(f for f in d["families"] if f["family"] == "webscout-#")
    assert top["delta"] == 30 and top["per_hour"] == pytest.approx(30 / 60 * 3600, rel=0.05)
    assert d["families"][0]["family"] == "webscout-#", "fastest changing family first"
    assert d["health"]["grade"] in ("good", "fair", "poor") and len(d["health"]["parts"]) == 7
    assert len(d["samples"]) == 4 and d["paused"] is False


def test_page_and_healthz_and_unknown(live):
    _s, port = live
    code, body, hdr = get(port, "/")
    assert code == 200 and b"yuma live" in body and "text/html" in hdr["Content-Type"]
    assert "Content-Security-Policy" in hdr
    assert b"innerHTML" not in body, "file names are untrusted: page must use textContent only"
    assert get(port, "/healthz")[:2] == (200, b"ok")
    assert get(port, "/nope")[0] == 404


def test_read_only_and_host_check(live):
    _s, port = live
    for method in ("POST", "PUT", "DELETE"):
        assert get(port, "/api/status", method=method)[0] == 405
    assert get(port, "/api/status", host="evil.example.com")[0] == 403
    assert get(port, "/api/status", host=f"localhost:{port}")[0] == 200
    assert get(port, "/api/status", host=f"[::1]:{port}")[0] == 200


def test_extra_host_allowed(tmp_path):
    state = LiveState(Policy(), roots=[str(tmp_path)], snapshot_fn=FakeTemp(), procs_fn=lambda: [],
                      store_factory=lambda: Store(tmp_path / "live.db"))
    srv = make_server(state, "127.0.0.1", 0, extra_hosts=["mybox"])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        assert get(port, "/healthz", host="mybox:1234")[0] == 200
        assert get(port, "/healthz", host="other")[0] == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_stream_sends_status_events(live):
    state, port = live
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/stream", timeout=5) as r:
        assert r.headers["Content-Type"] == "text/event-stream"
        line = r.readline().decode()
        assert line.startswith("data: ")
        first = json.loads(line[6:])
        assert first["temp"]["entries"] == 43
        r.readline()  # blank line ends the event
        state.sample_once()  # a new sample must reach the open stream
        nxt = b""
        while not nxt.startswith(b"data: "):
            nxt = r.readline()
        assert json.loads(nxt[6:])["temp"]["entries"] == 53


def test_report_endpoint_renders_and_is_cached(live):
    state, port = live
    code, body, _h = get(port, "/report")
    assert code == 200 and b"yuma report" in body
    assert get(port, "/report")[1] == body, "second hit inside the TTL is served from cache"


def test_client_abort_is_silent_but_real_errors_are_not(live, capsys):
    _state, port = live
    import socket
    s = socket.create_connection(("127.0.0.1", port))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")  # RST on close
    s.close()  # browser-style abort before sending a request
    time.sleep(0.5)
    assert "Traceback" not in capsys.readouterr().err
    srv = make_server(_state, "127.0.0.1", 0)
    try:
        try:
            raise ConnectionAbortedError("x")
        except ConnectionAbortedError:
            srv.handle_error(None, ("127.0.0.1", 1))
        assert "Traceback" not in capsys.readouterr().err
        try:
            raise ValueError("real bug")
        except ValueError:
            srv.handle_error(None, ("127.0.0.1", 1))
        assert "real bug" in capsys.readouterr().err
    finally:
        srv.server_close()


def test_sampler_survives_failures(tmp_path):
    calls = {"n": 0}

    def flaky(roots=None, full=True, excludes=None, workers=8, now=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("disk hiccup")
        return FakeTemp()(now=now)

    state = LiveState(Policy(), roots=[str(tmp_path)], interval=1, snapshot_fn=flaky, procs_fn=lambda: [],
                      store_factory=lambda: Store(tmp_path / "live.db"))
    t = threading.Thread(target=state.run, daemon=True)
    t.start()
    deadline = time.time() + 5
    while time.time() < deadline and state.status()["temp"] is None:
        time.sleep(0.1)
    state.stop.set()
    st = state.status()
    assert st["temp"] is not None and calls["n"] >= 2, "a failed sample must not stop the loop"
