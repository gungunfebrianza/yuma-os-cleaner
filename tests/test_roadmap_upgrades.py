"""Comprehensive regression tests for Phases 1–4: safety hardening, data integrity, zero-leak
guarantees, unified ledger/undo, and innovative micro-features."""
import http.client
import json
import os
import struct
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yuma import (
    bootperf,
    builds,
    detect,
    doctor,
    families,
    forecast,
    fsio,
    hibernate,
    live,
    memory,
    out,
    owners,
    pagefile,
    paths,
    policy,
    procs,
    quarantine,
    relocate,
    serve,
    startup,
    targets,
)
from yuma.cli import app
from yuma.snapshot import FamilyStat, Snapshot
from yuma.store import Store

GB = 1024**3
MB = 1024**2
OLD = time.time() - 10 * 86400


def _mk(path: Path, data: bytes = b"x" * 64, mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (mtime, mtime))
    return path


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    tdir = tmp_path / "temp"
    tdir.mkdir()
    adir = tmp_path / "appdata"
    adir.mkdir()
    monkeypatch.setenv("TEMP", str(tdir))
    monkeypatch.setenv("TMP", str(tdir))
    monkeypatch.setenv("TMPDIR", str(tdir))
    monkeypatch.setenv("LOCALAPPDATA", str(adir))
    monkeypatch.setattr(out, "_base", "human")
    out.set_mode("human")
    return tdir, adir


# ---- Phase 1: Safety & Data Integrity -----------------------------------------------------------

def test_process_lock_never_grows_across_acquires(tmp_path):
    lock_path = tmp_path / "watch.lock"
    for _ in range(25):
        with fsio.ProcessLock(lock_path) as ok:
            assert ok
    assert lock_path.stat().st_size == 1


def test_load_json_state_recovers_from_invalid_utf8_via_bak(tmp_path):
    p = tmp_path / "state.json"
    fsio.save_json_state(p, {"v": 1})
    fsio.save_json_state(p, {"v": 2})
    p.write_bytes(b"\xff\xfe\x00\x80not-utf8")
    assert fsio.load_json_state(p) == {"v": 1}


def test_lsof_chunking_and_fail_closed(monkeypatch, tmp_path):
    files = [_mk(tmp_path / f"f{i}.bin") for i in range(15)]
    chunks = owners._chunk_paths([str(f) for f in files], max_paths=4)
    assert len(chunks) == 4 and sum(len(c) for c in chunks) == 15

    def boom(*_a, **_k):
        raise OSError("E2BIG")

    monkeypatch.setattr(owners, "_run_lsof", boom)
    res = owners._lsof_map([str(files[0])], fail_closed=True)
    assert str(files[0]) in res and res[str(files[0])][0][1] == "unknown(lsof-error)"


def test_windows_thumbnails_glob_and_target_dedup():
    assert targets.WINDOWS_TARGETS["thumbnails"].paths == [r"%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db"]
    res = targets.resolve_targets("temp,temp")
    assert len(res) == 1 and res[0].name == "temp"


def test_pagefile_refuses_shrink_when_unmeasured_or_fresh_or_high_commit():
    unmeasured = pagefile.info(query=lambda: {}, files=lambda: [(r"C:\pagefile.sys", 32 * GB)])
    assert not unmeasured.measured and unmeasured.suggestion() is None

    measured = pagefile.PageInfo(
        auto=True,
        files=[pagefile.PageFile(r"C:\pagefile.sys", 32 * GB, 32 * GB, 1 * GB, 2 * GB)],
        ram=32 * GB,
        measured=True,
        uptime_s=10 * 3600,
    )
    assert measured.suggestion() is not None
    assert measured.suggestion(max_commit_pct=90.0) is None
    measured.uptime_s = 600.0
    assert measured.suggestion() is None


def test_hibernate_uac_script_guards_null_process():
    seen = []

    class FakeProc:
        returncode = 0
        stdout = ""
        stderr = ""

    ok, _ = hibernate.apply("off", admin=False, run=lambda cmd, **k: seen.append(cmd) or FakeProc())
    assert ok and "$ErrorActionPreference = 'Stop'" in seen[0][-1] and "if (-not $p)" in seen[0][-1]


def test_memory_never_close_protects_linux_and_macos_daemons():
    for critical in ("systemd", "launchd", "windowserver", "gnome-shell", "sshd", "dbus-daemon"):
        assert critical in memory.NEVER_CLOSE
    pm = [memory.ProcMem(100, "systemd", 50 * MB), memory.ProcMem(101, "WindowServer", 200 * MB)]
    plan = memory.plan_close(pm, ["systemd", "WindowServer"])
    assert not plan["targets"] and len(plan["refused"]) == 2


def test_procs_boundary_and_zero_create_time_guard():
    s = os.sep  # held keys use the OS separator (backslashes on Windows)
    aliases = [(f"{s}tmp", f"{s}tmp")]
    assert procs._entry_in_key(f"{s}home{s}user{s}tmp{s}data.json", aliases) is None
    assert procs._entry_in_key(f"--user-data-dir={s}tmp{s}profile-1{s}sub", aliases) == f"{s}tmp{s}profile-1"

    p_zero = procs.ProcInfo(999, 12345, 0.0, "mystery", ["--dir=/tmp/x"])
    assert procs.find_orphans([p_zero], ["/tmp"]) == []


def test_live_flag_arg_parsing_and_bounded_parts(tmp_path):
    assert live._arg_paths(["app", "--user-data-dir=/tmp/foo/bar"]) == [live._norm("/tmp/foo/bar")]
    d = tmp_path / "flat"
    for i in range(10):
        _mk(d / f"f{i}.bin", b"a" * 10)
    fs = live.folder_stats(str(d), depth=2, track_parts=False)
    assert fs.files == 10 and fs.parts == {}


def test_policy_strict_validation_and_new_sections():
    with pytest.raises(policy.PolicyError):
        policy._parse({"general": {"startup_alerts": "false"}})
    with pytest.raises(policy.PolicyError):
        policy._parse({"rule": [{"match": "foo*", "age_day": 1}]})  # typo caught!
    with pytest.raises(policy.PolicyError):
        policy._parse({"general": {"interval_minutes": 0}})
    with pytest.raises(policy.PolicyError):
        policy._parse({"rule": [{"match": "foo*", "age_days": float("nan")}]})
    pol = policy._parse({
        "stale": {"mode": "quarantine", "idle_hours": 4},
        "builds": {"mode": "suggest", "max_cost": "instant"},
        "quarantine": {"keep_days": 7, "max_gb": 5.0},
    })
    assert pol.stale_mode == "quarantine" and pol.builds_max_cost == "instant" and pol.quarantine_max_gb == 5.0


def test_store_readonly_migration_and_column_allowlist(tmp_path):
    dbp = tmp_path / "yuma.db"
    assert not dbp.exists()
    checks = doctor.run_doctor(db_path=dbp, q_base=tmp_path / "q", sb_base=tmp_path / "sb")
    assert not dbp.exists(), "doctor must never create a missing database"
    assert any(c.name == "database" and c.status == "ok" for c in checks)

    with Store(dbp) as st:
        with pytest.raises(ValueError):
            st.boot_upsert(1000.0, evil_col=1)
        assert st.maybe_prune(every_s=3600) is True
        assert st.maybe_prune(every_s=3600) is False


def test_detect_finds_byte_rate_across_quick_snapshots():
    t = time.time()
    s_full_old = Snapshot(ts=t - 3600, full=True, free_bytes=50 * GB, disk_bytes=100 * GB,
                          families={"leak-#": FamilyStat("leak-#", entries=1, files=1, bytes=100 * MB)})
    s_quick = Snapshot(ts=t - 4000, full=False, free_bytes=50 * GB, disk_bytes=100 * GB,
                       families={"leak-#": FamilyStat("leak-#", entries=1)})
    s_cur = Snapshot(ts=t, full=True, free_bytes=48 * GB, disk_bytes=100 * GB,
                     families={"leak-#": FamilyStat("leak-#", entries=2, files=2, bytes=900 * MB)})
    # s_quick is window[0] (oldest), s_full_old is window[1]: detect must pick s_full_old for rate-bytes!
    alerts = detect.detect([s_quick, s_full_old], s_cur, policy.Policy(rate_mb_per_hour=500))
    assert any(a.key == "rate-bytes:leak-#" for a in alerts)


def test_forecast_caps_noise_and_simulates_what_if():
    t = time.time()
    snaps = [
        Snapshot(ts=t - 7200, full=True, free_bytes=20 * GB, disk_bytes=100 * GB,
                 families={"bad-#": FamilyStat("bad-#", bytes=1 * GB)}),
        Snapshot(ts=t - 3600, full=True, free_bytes=18 * GB, disk_bytes=100 * GB,
                 families={"bad-#": FamilyStat("bad-#", bytes=3 * GB)}),
        Snapshot(ts=t, full=True, free_bytes=16 * GB, disk_bytes=100 * GB,
                 families={"bad-#": FamilyStat("bad-#", bytes=5 * GB)}),
    ]
    fc = forecast.forecast_disk(snaps)
    assert fc is not None and fc.days_to_full is not None
    sims = forecast.what_if_forecast(snaps, fc)
    assert sims and sims[0]["families"] == ["bad-#"] and sims[0]["projected_days_to_full"] is None


def test_bootperf_fast_startup_and_diff_boots():
    assert bootperf._effective_boot_key(1000.0, 5000.0) == 5000.0
    assert bootperf._effective_boot_key(1000.0, 1050.0) == 1000.0
    rows = [
        {"boot_start": 3000, "settle_s": 28.0, "settled": 1, "post_ms": None, "enabled_keys": ["a", "b", "c"]},
        {"boot_start": 2000, "settle_s": 300.0, "settled": 0, "post_ms": None, "enabled_keys": ["a", "b"]},
        {"boot_start": 1000, "settle_s": 18.0, "settled": 1, "post_ms": None, "enabled_keys": ["a", "b"]},
    ]
    diff = bootperf.diff_boots(rows)
    assert diff is not None and diff["delta_s"] == 10.0 and diff["added"] == ["c"]


def test_families_numeric_suffix_and_expand_path(monkeypatch):
    assert families.family_of("tmp.12345") == "tmp.#"
    assert families.family_of("report.log") == "report.log"
    monkeypatch.delenv("TMPDIR", raising=False)
    if paths.IS_LINUX:
        assert paths.expand_path("${TMPDIR}/foo") == "/tmp/foo"


def test_lnk_utf16le_parser_preserves_chars_with_zero_low_byte(tmp_path):
    # U+0100 ('Ā') encodes in UTF-16-LE as b"\x00\x01"; naive find(b"\x00\x00") truncated early!
    target = "C:\\dir\\\u0100app.exe"
    utf16 = target.encode("utf-16-le") + b"\x00\x00"
    li_hdr = 36
    li_size = li_hdr + len(utf16)
    flags = 0x02 | 0x80  # HasLinkInfo | IsUnicode
    header = struct.pack("<II", 0x4C, 0) + b"\x00" * 12 + struct.pack("<I", flags) + b"\x00" * (0x4C - 24)
    linkinfo = struct.pack("<IIIIIIIII", li_size, li_hdr, 0x01, 0, 0, 0, 0, li_hdr, 0) + utf16
    lnk = tmp_path / "t.lnk"
    lnk.write_bytes(header + linkinfo)
    parsed = startup._parse_lnk_binary(str(lnk))
    assert parsed is not None and target in parsed


def test_relocate_undo_cleans_bak(isolated, tmp_path, monkeypatch):
    monkeypatch.setattr(relocate, "broadcast", lambda: None)
    vals = {"TEMP": (r"C:\orig", relocate.REG_EXPAND_SZ)}

    class Reg:
        def get(self, n):
            return vals.get(n)
        def set(self, n, v, k=relocate.REG_EXPAND_SZ):
            vals[n] = (v, k)
        def delete(self, n):
            vals.pop(n, None)

    reg = Reg()
    base = str(tmp_path / "redir")
    relocate.apply(relocate.plan(base, ["temp"], reg), reg)
    relocate.apply(relocate.plan(base, ["cargo"], reg), reg)
    assert relocate.saved_path().with_name(relocate.saved_path().name + ".bak").exists()
    relocate.undo(reg)
    assert not relocate.saved_path().exists()
    assert not relocate.saved_path().with_name(relocate.saved_path().name + ".bak").exists()


# ---- Phase 2: Leaks, Concurrency & Server Hardening ---------------------------------------------

def test_serve_ipv6_loopback_spoof_blocked_and_instant_shutdown(tmp_path):
    class H:
        allowed_hosts = {"localhost", "127.0.0.1", "::1"}
        _host_ok = serve._Handler._host_ok

        def __init__(self, host, client):
            self.headers = {"Host": host}
            self.client_address = (client, 5555)

    assert H("::1", "::1")._host_ok()
    assert not H("::1", "192.168.1.50")._host_ok()  # bare IPv6 Host header forged from LAN!

    st = serve.LiveState(policy.Policy(), roots=[str(tmp_path)], interval=30,
                         snapshot_fn=lambda *a, **k: Snapshot(ts=time.time(), full=False),
                         procs_fn=lambda: [], store_factory=lambda: Store(tmp_path / "s.db"))
    t = threading.Thread(target=st.run, daemon=True)
    t.start()
    time.sleep(0.05)
    t0 = time.monotonic()
    st.shutdown()
    t.join(timeout=2.0)
    assert not t.is_alive() and time.monotonic() - t0 < 1.5


def test_serve_control_plane_endpoints(isolated, tmp_path):
    st = serve.LiveState(policy.Policy(), roots=[str(tmp_path)], interval=10, allow_changes=True,
                         snapshot_fn=lambda *a, **k: Snapshot(ts=time.time(), full=False),
                         procs_fn=lambda: [], store_factory=lambda: Store(tmp_path / "s.db"))
    srv = serve.make_server(st, "127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        for path in ("/api/doctor", "/api/quarantine", "/api/policy"):
            conn.request("GET", path, headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            assert resp.status == 200, path
            assert isinstance(json.loads(resp.read()), dict)
        conn.request(
            "POST", "/api/control/pause",
            body=json.dumps({"reason": "maintenance"}),
            headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json",
                     "X-Yuma-Token": srv.token},
        )
        r = conn.getresponse()
        assert r.status == 200 and json.loads(r.read())["paused"] is True
        assert policy.is_paused()
        conn.request(
            "POST", "/api/control/resume",
            body=json.dumps({}),
            headers={"Host": f"127.0.0.1:{port}", "Content-Type": "application/json",
                     "X-Yuma-Token": srv.token},
        )
        r = conn.getresponse()
        assert r.status == 200 and json.loads(r.read())["paused"] is False
        assert not policy.is_paused()
    finally:
        st.shutdown()
        srv.shutdown()
        srv.server_close()


def test_quarantine_lazy_dir_and_size_cap_purge(tmp_path):
    base = tmp_path / "q"
    q_empty = quarantine.Quarantine(base=base, run_id="empty1")
    assert not q_empty.run_dir.exists(), "0-file quarantine run should not create empty folders"

    f1 = _mk(tmp_path / "a.bin", b"1" * 1000)
    f2 = _mk(tmp_path / "b.bin", b"2" * 1000)
    with quarantine.Quarantine(base=base, run_id="20260101-000001") as q1:
        q1.stash("t", str(f1), 1000)
    with quarantine.Quarantine(base=base, run_id="20260102-000002") as q2:
        q2.stash("t", str(f2), 1000)
    # Size cap purges oldest run even when keep_days=365 (each run is ~1000B file + ~150B manifest)
    runs, freed = quarantine.purge(365, base=base, max_total_bytes=1500)
    assert runs == 1 and freed >= 1000
    assert not (base / "20260101-000001").exists() and (base / "20260102-000002").exists()


# ---- Phase 3 & Phase 4: Coherence, Universal Undo & Innovative Micro-Features -------------------

def test_clean_quarantine_stats_purge_and_universal_undo(isolated):
    tdir, _adir = isolated
    f1 = _mk(tdir / "old1.log", b"L" * 500, mtime=OLD)
    f2 = _mk(tdir / "old2.tmp", b"T" * 500, mtime=OLD)
    fresh = _mk(tdir / "fresh.tmp", b"N" * 300, mtime=time.time())

    runner = CliRunner()
    # 1. --explain on scan
    r_scan = runner.invoke(app, ["scan", "--target", "temp", "--min-age-days", "7", "--explain"])
    assert r_scan.exit_code == 0 and "Kept in temp:" in r_scan.output and "younger than 7d" in r_scan.output

    # 2. Clean with --quarantine
    r_clean = runner.invoke(app, ["clean", "--target", "temp", "--min-age-days", "7", "--execute", "--yes", "--quarantine"])
    assert r_clean.exit_code == 0 and not f1.exists() and not f2.exists() and fresh.exists()

    # 3. Stats distinguishes quarantined (not yet freed!) from permanently freed
    r_stats = runner.invoke(app, ["stats"])
    assert r_stats.exit_code == 0 and "Quarantined (space freed upon purge):" in r_stats.output

    # 4. History & universal undo brings the files right back!
    r_hist = runner.invoke(app, ["history", "--reversible"])
    assert r_hist.exit_code == 0 and "quarantine" in r_hist.output
    r_undo = runner.invoke(app, ["undo", "--yes"])
    assert r_undo.exit_code == 0, r_undo.output
    assert f1.exists() and f2.exists()


def test_selective_restore_list_match_dryrun_and_to_dir(isolated, tmp_path):
    tdir, _adir = isolated
    f1 = _mk(tdir / "keep.log", b"logdata", mtime=OLD)
    f2 = _mk(tdir / "skip.bin", b"bindata", mtime=OLD)
    q = quarantine.Quarantine(run_id="sel1")
    with q:
        q.stash("temp", str(f1), 7)
        q.stash("temp", str(f2), 7)

    runner = CliRunner()
    r_list = runner.invoke(app, ["restore", "sel1", "--list", "--match", "*.log"])
    assert r_list.exit_code == 0 and "keep.log" in r_list.output and "skip.bin" not in r_list.output

    r_dry = runner.invoke(app, ["restore", "sel1", "--match", "*.log", "--dry-run"])
    assert r_dry.exit_code == 0 and "Would restore 1" in r_dry.output and not f1.exists()

    alt = tmp_path / "alt_restore"
    r_to = runner.invoke(app, ["restore", "sel1", "--match", "*.log", "--to", str(alt)])
    assert r_to.exit_code == 0 and "Restored 1" in r_to.output
    assert not f2.exists()
    assert any(p.name == "keep.log" for p in alt.rglob("keep.log"))


def test_builds_cost_tiers_and_keep_recent_projects(tmp_path):
    old_t = time.time() - 7200
    recent_t = time.time() - 3600
    p_old = tmp_path / "old_proj" / "__pycache__"
    p_new = tmp_path / "new_proj" / "__pycache__"
    p_cargo = tmp_path / "rust_proj" / "target"
    _mk(p_old / "a.pyc", b"x" * 100, mtime=old_t)
    _mk(p_new / "b.pyc", b"x" * 100, mtime=recent_t)
    _mk(p_cargo / "CACHEDIR.TAG", builds.CACHEDIR_SIGNATURE + b"\n", mtime=old_t)
    _mk(p_cargo / "huge.bin", b"x" * 100, mtime=old_t)

    b_old = builds.Build(str(p_old), "python bytecode", 100, 1, old_t)
    b_new = builds.Build(str(p_new), "python bytecode", 100, 1, recent_t)
    b_heavy = builds.Build(str(p_cargo), "cargo target", 500 * MB, 2, old_t)
    assert b_old.cost == "instant" and b_heavy.cost == "heavy"

    kept, spared = builds.filter_builds([b_old, b_new, b_heavy], max_cost="fast", keep_recent_projects=1)
    assert [b.path for b in kept] == [str(p_old)]
    assert {b.path for b in spared} == {str(p_new), str(p_cargo)}


def test_rescue_goal_seeking_and_quarantine(isolated):
    tdir, _adir = isolated
    old_t = time.time() - 10 * 3600
    d1 = tdir / "stale_big"
    d2 = tdir / "stale_small"
    _mk(d1 / "a.bin", b"x" * (2 * MB), mtime=old_t)
    os.utime(d1, (old_t, old_t))
    _mk(d2 / "b.bin", b"y" * (1 * MB), mtime=old_t)
    os.utime(d2, (old_t, old_t))

    runner = CliRunner()
    # Goal of 0.0015 GB (~1.5 MB) picks the biggest stale folder (2 MB) and stops without touching stale_small!
    res = runner.invoke(app, ["rescue", "--skip", "caches", "--goal", "0.0015", "--quarantine", "--execute", "--yes"])
    assert res.exit_code == 0, res.output
    assert not d1.exists() and d2.exists()
    assert "quarantined" in res.output


def test_policy_suggest_and_simulate(isolated):
    now = time.time()
    with Store() as st:
        st.add_snapshot(Snapshot(ts=now - 3 * 86400, full=True, free_bytes=50 * GB, disk_bytes=100 * GB,
                                 families={"webscout-#": FamilyStat("webscout-#", entries=5, files=5, bytes=50 * MB, sample="webscout-1")}))
        st.add_snapshot(Snapshot(ts=now, full=True, free_bytes=49 * GB, disk_bytes=100 * GB,
                                 families={"webscout-#": FamilyStat("webscout-#", entries=50, files=50, bytes=500 * MB, sample="webscout-9")}))

    runner = CliRunner()
    r_sug = runner.invoke(app, ["policy", "--suggest"])
    assert r_sug.exit_code == 0 and 'match = "webscout-*"' in r_sug.output

    policy.policy_path().write_text('[[rule]]\nmatch = "webscout-*"\nage_days = 1\nmode = "quarantine"\n', encoding="utf-8")
    r_sim = runner.invoke(app, ["policy", "--simulate", "7"])
    assert r_sim.exit_code == 0 and "Would quarantine:" in r_sim.output and "webscout-#" in r_sim.output


def test_health_includes_live_memory_pillar_and_handle_advice(isolated, monkeypatch):
    runner = CliRunner()
    monkeypatch.setattr(out, "_base", "json")
    res = runner.invoke(app, ["health"])
    assert res.exit_code == 0
    payload = json.loads(res.output)
    mem_part = next(p for p in payload["parts"] if p["name"] == "memory")
    assert mem_part["detail"] != "not sampled"

    adv = memory.advise({
        "percent": 50.0, "total": 16 * GB, "used": 8 * GB, "commit_total": 10 * GB, "commit_limit": 20 * GB,
        "commit_peak": 19 * GB, "handle_count": 350_000, "swap_used": 0, "swap_total": 0,
        "leaks": [], "spikes": [], "groups": [], "startup": [], "session": None,
    })
    texts = [a["text"] for a in adv]
    assert any("open kernel handles" in t for t in texts)
    assert any("Commit charge peaked" in t for t in texts)


# ---- Post-audit regression guards ---------------------------------------------------------------

def test_all_internal_yuma_imports_resolve():
    """AST guard: every lazy or eager `from yuma... import sym` across yuma/ must resolve to a
    real module attribute or submodule (prevents hidden ImportError inside except blocks)."""
    import ast
    import importlib

    pkg_dir = Path(__file__).resolve().parent.parent / "yuma"
    missing = []
    for p in sorted(pkg_dir.glob("*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"), str(p))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("yuma"):
                mod = importlib.import_module(node.module)
                for alias in node.names:
                    if alias.name == "*" or hasattr(mod, alias.name):
                        continue
                    try:
                        importlib.import_module(f"{node.module}.{alias.name}")
                    except ImportError:
                        missing.append(f"{p.name}:{node.lineno} -> {node.module}.{alias.name}")
    assert not missing, f"Broken internal imports: {missing}"


def test_watch_samples_memory_and_fires_commit_alert(isolated, tmp_path, monkeypatch):
    from yuma import watch

    tdir, _adir = isolated
    monkeypatch.setattr(
        memory, "sample_system",
        lambda: memory.SysMem(16 * GB, 4 * GB, 75.0, 0, 0, 1000.0, commit_total=19 * GB, commit_limit=20 * GB),
    )
    monkeypatch.setattr(memory, "sample_processes", lambda: [memory.ProcMem(1, "app", 500 * MB)])
    pol = policy.Policy(memory_commit_alert_pct=90.0, idle_minutes=0, min_gain_mb=0)
    with Store(tmp_path / "m.db") as st:
        rep = watch.tick(pol, st, roots=[str(tdir)], force=True, idle_fn=lambda: 1e6,
                         procs_fn=lambda: [], sample_mem=True)
        sysrows, apps = st.mem_hourly(0)
        assert len(sysrows) == 1 and apps and apps[0]["name"] == "app"
        mem_part = next(p for p in rep.health.parts if p.name == "memory")
        assert mem_part.detail != "not sampled"
        assert any(a.key == "mem-commit" for a in rep.alerts)


def test_watch_executes_stale_and_builds_policy_steps(isolated, tmp_path):
    from yuma import watch

    tdir, _adir = isolated
    old_t = time.time() - 10 * 3600
    stale_dir = tdir / "stale_run_42"
    _mk(stale_dir / "data.bin", b"s" * 2048, mtime=old_t)
    os.utime(stale_dir, (old_t, old_t))

    proj_dir = tmp_path / "proj" / "__pycache__"
    _mk(proj_dir / "x.pyc", b"b" * 1024, mtime=old_t)
    os.utime(proj_dir, (old_t, old_t))

    pol = policy.Policy(
        stale_mode="quarantine", stale_idle_hours=2.0,
        builds_mode="delete", builds_idle_minutes=30.0, builds_max_cost="instant",
        builds_paths=[str(tmp_path / "proj")],
        idle_minutes=0, min_gain_mb=0,
    )
    with Store(tmp_path / "wb.db") as st:
        rep = watch.tick(pol, st, roots=[str(tdir)], force=True, idle_fn=lambda: 1e6,
                         procs_fn=lambda: [], quarantine_base=tmp_path / "q")
    assert not stale_dir.exists()
    assert not proj_dir.exists()
    assert any("stale temp" in m for m in rep.extras)
    assert any("build caches" in m for m in rep.extras)


def test_restore_updates_quarantined_stats_accurately(isolated, monkeypatch):
    tdir, _adir = isolated
    _mk(tdir / "a.bin", b"A" * 2000, mtime=OLD)
    runner = CliRunner()
    assert runner.invoke(app, ["clean", "--target", "temp", "--min-age-days", "7",
                               "--execute", "--yes", "--quarantine"]).exit_code == 0
    monkeypatch.setattr(out, "_base", "json")
    s1 = json.loads(runner.invoke(app, ["stats"]).output)
    assert s1["quarantined"] == 2000 and s1["total"] == 0

    runs = quarantine.list_runs()
    assert len(runs) == 1
    assert runner.invoke(app, ["restore", runs[0].name]).exit_code == 0
    s2 = json.loads(runner.invoke(app, ["stats"]).output)
    assert s2["quarantined"] == 0


def test_process_lock_acquire_wait_and_notify_cleanup_title(tmp_path):
    from yuma import notify

    lp = tmp_path / "shared.lock"
    l1 = fsio.ProcessLock(lp)
    assert l1.acquire()

    def release_later():
        time.sleep(0.15)
        l1.release()

    threading.Thread(target=release_later, daemon=True).start()
    l2 = fsio.ProcessLock(lp)
    assert l2.acquire_wait(timeout_s=2.0)
    l2.release()

    sent = []
    notify.toast_many([("yuma: cleaned", "a"), ("yuma: cleaned", "b")], sender=lambda t, b: sent.append((t, b)) or True)
    assert len(sent) == 1 and "cleanups" in sent[0][0]


def test_serve_live_page_has_control_plane_ui(isolated, tmp_path):
    st = serve.LiveState(policy.Policy(), roots=[str(tmp_path)], interval=10, allow_changes=True,
                         snapshot_fn=lambda *a, **k: Snapshot(ts=time.time(), full=False),
                         procs_fn=lambda: [], store_factory=lambda: Store(tmp_path / "s.db"))
    srv = serve.make_server(st, "127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
        body = conn.getresponse().read().decode("utf-8")
        assert "ctrl-pause-btn" in body and "ctrl-purge-btn" in body and "/api/doctor" in body
    finally:
        st.shutdown()
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("offset", [0, 900, 1800, 3600, Store.THIN_S - 900])
def test_store_prune_boundary_offsets_never_keep_nonfull_stragglers(tmp_path, offset):
    base_now = 1_800_000_000 - (1_800_000_000 % Store.THIN_S) + offset
    with Store(tmp_path / f"b{offset}.db") as st:
        for k in range(12 * 96):
            st.add_snapshot(Snapshot(ts=base_now - k * 900, full=(k % 4 == 0),
                                     families={"f": FamilyStat("f", 1, 1, 1)}))
        st.prune(now=base_now)
        old = [s for s in st.snapshots(since=0) if s.ts < base_now - Store.DETAIL_DAYS * 86400]
        assert old and all(s.full for s in old)
