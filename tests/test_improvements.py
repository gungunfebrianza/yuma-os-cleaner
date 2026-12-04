"""Regression tests for performance, precision, safety, zero-leak, and micro-UI/UX upgrades."""
import atexit
import json
import os
import struct
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from yuma import (cleaner, forecast, live, memory, notify, out, quarantine, recent, relocate, report,
                  sandbox, serve, startup, startup_page, watch)
from yuma.audit import AuditLogger, MAX_TRACKED_FOLDERS
from yuma.cli import app
from yuma.policy import Policy, Rule
from yuma.snapshot import FamilyStat, Snapshot
from yuma.store import Store
from yuma.targets import Target

GB = 1024**3
MB = 1024**2
OLD = time.time() - 30 * 86400


def _mk(path: Path, data: bytes = b"x", mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (mtime, mtime))
    return path


# ---- 1. Store: WAL, O(1) last_snapshot, batch ops, pruning, context manager ----

def test_store_wal_context_manager_batch_and_last_snapshot(tmp_path):
    db_path = tmp_path / "yuma.db"
    with Store(db_path) as st:
        mode = st.db.execute("PRAGMA journal_mode").fetchone()[0].lower()
        assert mode == "wal"
        t0 = time.time() - 60 * 86400  # older than 30 days!
        st.add_snapshot(Snapshot(ts=t0, full=True, free_bytes=10, disk_bytes=20,
                                 families={"old": FamilyStat("old", 1, 1, 100)}))
        st.add_snapshot(Snapshot(ts=t0 + 100, full=False, free_bytes=11, disk_bytes=20,
                                 families={"q": FamilyStat("q", 2, 0, 0)}))
        last_full = st.last_snapshot(full_only=True)
        assert last_full is not None and "old" in last_full.families
        last_any = st.last_snapshot(full_only=False)
        assert last_any is not None and not last_any.full and "q" in last_any.families

        st.add_events([
            {"kind": "alert", "key": "k1", "message": "m1", "ts": time.time()},
            {"kind": "alert", "key": "k2", "message": "m2", "ts": time.time()},
        ])
        assert len(st.events(kind="alert")) == 2

        st.startup_usage_bump_many([("a", 100.0, True, False), ("b", 100.0, True, True)])
        usage = st.startup_usage_all()
        assert usage["a"]["running_samples"] == 1 and usage["b"]["window_samples"] == 1

        # Old dry-run startup_log and old boots are pruned
        very_old = time.time() - 400 * 86400
        st.startup_log_add(key="k", name="n", source="run", action="disable", before={}, after={},
                           ok=True, dry_run=True, ts=very_old)
        st.boot_upsert(very_old, settle_s=10.0)
        st.prune(keep_days=90)
        assert st.startup_log() == []
        assert st.boots() == []


# ---- 2. AuditLogger: no atexit leak + bounded folders ----

def test_audit_unregisters_atexit_and_bounds_folders(tmp_path, monkeypatch):
    registered = []
    unregistered = []
    monkeypatch.setattr(atexit, "register", lambda fn: registered.append(fn))
    monkeypatch.setattr(atexit, "unregister", lambda fn: unregistered.append(fn))

    with AuditLogger(tmp_path) as a:
        for i in range(MAX_TRACKED_FOLDERS + 50):
            a.log_delete("temp", os.path.join(str(tmp_path), f"d{i}", "f.bin"), i + 1)
        assert len(a._pending["temp"]["folders"]) <= MAX_TRACKED_FOLDERS
    assert len(registered) == 1 and unregistered == registered


# ---- 3. Quarantine: unique run_id, failed move exclusion, path traversal guard ----

def test_quarantine_unique_ids_traversal_guard_and_failed_move(tmp_path, monkeypatch):
    base = tmp_path / "q"
    q1 = quarantine.Quarantine(base)
    q2 = quarantine.Quarantine(base)
    assert q1.run_id != q2.run_id

    with pytest.raises(ValueError):
        quarantine.restore("../escape", base)
    with pytest.raises(ValueError):
        quarantine.Quarantine(base, run_id="bad/id")

    src = _mk(tmp_path / "src" / "locked.bin", b"12345")
    monkeypatch.setattr(quarantine.shutil, "move", lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("locked")))
    with q1:
        with pytest.raises(PermissionError):
            q1.stash("temp", str(src), 5)
    h = quarantine.quarantine_health(14, base)
    row = next(r for r in h["runs"] if r["run"] == q1.run_id)
    assert row["files"] == 0 and row["restored"] == 0


# ---- 4. Cleaner: cloud placeholder 0B, CleanPlan single-pass ----

def test_cloud_placeholder_counts_zero_disk_bytes():
    st_cloud = SimpleNamespace(st_size=5 * GB, st_file_attributes=cleaner.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
    assert cleaner.is_cloud_placeholder(st_cloud)
    assert cleaner.disk_size("C:\\fake.bin", st_cloud) == 0
    st_normal = SimpleNamespace(st_size=4096, st_file_attributes=0)
    assert not cleaner.is_cloud_placeholder(st_normal)
    assert cleaner.disk_size("C:\\normal.bin", st_normal) == 4096


def test_clean_plan_reuses_dry_run_without_rewalking(tmp_path, monkeypatch):
    root = tmp_path / "t"
    _mk(root / "a" / "f1.tmp", b"hello")
    _mk(root / "b" / "f2.tmp", b"world!")
    target = Target("t", [str(root)], "", literal=True)
    plan = cleaner.CleanPlan()
    pre = cleaner.clean_target(target, 7, dry_run=True, collect_plan=plan)
    assert pre.deleted == 2 and len(plan.items) == 2

    monkeypatch.setattr(cleaner, "_iter_files", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("rewalked!")))
    real = cleaner.clean_target(target, 7, dry_run=False, plan=plan)
    assert real.deleted == 2 and real.bytes_freed == 11 and real.duration_s > 0


# ---- 5. Recent: USN_RECORD_V3 (128-bit ID) + memoryview ----

def test_recent_parse_records_v3_and_memoryview():
    ft = int((time.time() + recent.EPOCH_DIFF) * 10_000_000)
    name = "big.dat".encode("utf-16-le")
    ref16 = b"\x01\x02" + b"\x00" * 14
    parent16 = b"\x05" + b"\x00" * 15
    rec = recent._RECORD_V3.pack(
        recent._RECORD_V3.size + len(name), 3, 0, ref16, parent16, 0, ft,
        recent.USN_REASON_FILE_CREATE | recent.USN_REASON_DATA, 0, 0, 0, len(name), recent._RECORD_V3.size,
    ) + name
    buf = bytearray(struct.pack("<q", 4242) + rec)
    nxt, recs = recent.parse_records(memoryview(buf), time.time() - 60)
    assert nxt == 4242
    assert ref16 in recs and recs[ref16][1] is True and recs[ref16][2] is False


# ---- 6. Watch: 24.85-day & 49.7-day tick wraparound + no "restore None" ----

def test_tick_delta_ms_handles_signed_overflow_and_uint32_wrap():
    # Past 24.85 days: GetTickCount() as signed int32 becomes negative (-2147483648 == 0x80000000)
    assert watch._tick_delta_ms(-2147483648, 0x7FFFF000) == 0x1000
    # Past 49.7 days: uint32 wraps around from 0xFFFFFF00 to 0x00000200
    assert watch._tick_delta_ms(0x00000200, 0xFFFFFF00) == 0x300


def test_watch_delete_toast_never_prints_restore_none(tmp_path):
    root = tmp_path / "t"
    _mk(root / "delme-1" / "a.bin", b"x" * (2 * MB))
    sent = []
    pol = Policy(min_gain_mb=0, rules=[Rule("delme-*", age_days=1, mode="delete")])
    with Store(tmp_path / "w.db") as st:
        watch.tick(pol, st, roots=[str(root)], idle_fn=lambda: 10_000, procs_fn=lambda: [],
                   notify=lambda t, b: sent.append((t, b)))
    cleaned = [b for t, b in sent if t == "yuma: cleaned"]
    assert cleaned and "None" not in cleaned[0] and "permanently deleted" in cleaned[0]


# ---- 7. Notify: word-boundary clipping & coalescing ----

def test_notify_clip_and_coalesce():
    clipped = notify._clip("alpha beta gamma delta epsilon", 15)
    assert len(clipped) <= 15 and clipped.endswith("…") and "gamm…" not in clipped
    sent = []
    notify.toast_many([("t1", "first"), ("t2", "second")], sender=lambda t, b: sent.append((t, b)) or True)
    assert len(sent) == 1 and "2 alerts" in sent[0][0] and "first | second" in sent[0][1]


# ---- 8. Relocate: write-ahead atomic save before registry mutation ----

def test_relocate_persists_originals_before_registry_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.setattr(relocate, "broadcast", lambda: None)

    class FailingReg:
        def __init__(self):
            self.calls = 0

        def get(self, name):
            return (f"ORIG_{name}", relocate.REG_EXPAND_SZ)

        def set(self, name, value, kind=relocate.REG_EXPAND_SZ):
            self.calls += 1
            if self.calls == 2:
                raise OSError("registry write denied")

    reg = FailingReg()
    changes = relocate.plan(str(tmp_path / "redir"), ["temp"], reg)
    with pytest.raises(OSError):
        relocate.apply(changes, reg)
    saved = json.loads(relocate.saved_path().read_text(encoding="utf-8"))
    assert saved["TEMP"]["value"] == "ORIG_TEMP" and saved["TMP"]["value"] == "ORIG_TMP"


# ---- 9. Forecast: outlier-resistant Theil-Sen slope + confidence ----

def test_forecast_resists_single_outlier():
    t0 = 1_000_000.0
    # Steady -1 GB/hour drain, with one transient +15 GB outlier spike in the middle
    snaps = [Snapshot(ts=t0 + i * 3600, full=True,
                      free_bytes=(100 - i + (15 if i == 4 else 0)) * GB, disk_bytes=200 * GB)
             for i in range(10)]
    fc = forecast.forecast_disk(snaps)
    assert fc is not None
    assert fc.bytes_per_day == pytest.approx(-24 * GB, rel=0.05)
    assert fc.confidence is not None and 0.0 <= fc.confidence <= 1.0


# ---- 10. Memory: bounded _names & non-negative unowned ----

def test_mem_tracker_prunes_vanished_names_and_clamps_unowned():
    tr = memory.MemTracker(keep=3)
    sysm = memory.SysMem(16 * GB, 8 * GB, 50.0)
    # Shared rss (10 GB) exceeds system.used (8 GB), while private is 2 GB -> unowned must be positive (6 GB)
    v = tr.add(100.0, [memory.ProcMem(1, "ephemeral.exe", 10 * GB, private=2 * GB)], sysm)
    assert v["unowned"] == 6 * GB
    for i in range(1, 5):
        tr.add(100.0 + i * 30, [memory.ProcMem(2, "steady.exe", 200 * MB, private=150 * MB)], sysm)
    assert "ephemeral.exe" not in tr._names


# ---- 11. Startup: pure-Python .lnk binary parser ----

def test_parse_lnk_binary_extracts_target_and_args(tmp_path):
    target_b = b"C:\\Apps\\Demo\\demo.exe\x00"
    vol_id = struct.pack("<IIII", 16, 3, 0, 16)
    li_hdr = 28
    li_size = li_hdr + len(vol_id) + len(target_b)
    link_info = struct.pack("<IIIIIII", li_size, li_hdr, 0x01, li_hdr, li_hdr + len(vol_id), 0, 0) + vol_id + target_b
    args_str = "--minimized"
    args_bytes = struct.pack("<H", len(args_str)) + args_str.encode("utf-16-le")
    # Flags: HasLinkInfo (0x02) | HasArguments (0x20) | IsUnicode (0x80)
    header = struct.pack("<I16sI", 0x4C, b"\x00" * 16, 0x02 | 0x20 | 0x80) + b"\x00" * (76 - 24)
    lnk = tmp_path / "demo.lnk"
    lnk.write_bytes(header + link_info + args_bytes)
    assert startup._parse_lnk_binary(str(lnk)) == '"C:\\Apps\\Demo\\demo.exe" --minimized'


# ---- 12. Sandbox: app name sanitization ----

def test_sandbox_sanitizes_app_name():
    assert ".." not in sandbox._sanitize_app("../../evil\\name")
    assert "/" not in sandbox._sanitize_app("a/b/c")
    assert sandbox._sanitize_app("...") == "app"


# ---- 13. Web UI & Report: zero innerHTML (XSS-safe) + micro-UX elements ----

def test_web_and_report_html_safety_and_micro_ux(tmp_path):
    assert "innerHTML" not in serve.LIVE_PAGE
    assert "syncTable" in serve.LIVE_PAGE and "pause-btn" in serve.LIVE_PAGE and "mconfirm" in serve.LIVE_PAGE
    assert "Freeze display" in serve.LIVE_PAGE and "visibilitychange" in serve.LIVE_PAGE
    assert "yuma-theme" in serve.LIVE_PAGE and "mselected" in serve.LIVE_PAGE and "revisions" in serve.LIVE_PAGE
    assert "innerHTML" not in startup_page.STARTUP_PAGE
    assert "confirm-bar" in startup_page.STARTUP_PAGE and "toast-undo" in startup_page.STARTUP_PAGE
    assert "aria-sort" in startup_page.STARTUP_PAGE and "action-result" in startup_page.STARTUP_PAGE
    assert "indeterminate" in startup_page.STARTUP_PAGE and "yuma-startup-sort" in startup_page.STARTUP_PAGE

    with Store(tmp_path / "r.db") as st:
        data = report.collect_report(st, Policy(), days=7, analysis=None, quarantine_base=tmp_path / "q")
    html_out = report.render_report(data)
    assert "innerHTML" not in html_out
    assert "@media print" in html_out and "prefers-reduced-motion" in html_out
    assert "section-toggle" in html_out and "Report sections" in html_out and "back-top" in html_out


def test_live_state_revisions_adaptive_interval_and_status_cache(tmp_path):
    entries = {"n": 4}

    def snap(_roots, full=False, now=None):
        return Snapshot(ts=now or time.time(), full=full, free_bytes=10, disk_bytes=20,
                        families={"stable": FamilyStat("stable", entries=entries["n"])})

    state = serve.LiveState(Policy(), roots=[str(tmp_path)], interval=10, snapshot_fn=snap,
                            store_factory=lambda: (_ for _ in ()).throw(AssertionError("status hit the store")))
    # Keep this focused on quick-snapshot scheduling; each independently scheduled component has
    # its own tests elsewhere.
    state._orphans_at = state._mem_at = state._health_at = state._history_at = 10_000
    for i in range(7):
        state.sample_once(now=100 + i * 10)
    status = state.status()
    assert status["effective_interval"] == 30
    assert status["revisions"]["temp"] == 7
    assert status["events"] == [] and status["last_full"] is None
    entries["n"] += 1
    state.sample_once(now=200)
    assert state.status()["effective_interval"] == 10


def test_stale_startup_view_returns_immediately_while_refreshing(tmp_path):
    entered, release = threading.Event(), threading.Event()
    calls = {"n": 0}

    def scan(_store):
        calls["n"] += 1
        if calls["n"] > 1:
            entered.set()
            release.wait(2)
        return []

    state = serve.LiveState(Policy(), startup_fn=scan, store_factory=lambda: Store(tmp_path / "startup.db"))
    assert state.get_startup() == []
    state._startup_at = 0
    started = time.monotonic()
    assert state.get_startup() == []
    assert time.monotonic() - started < 0.2 and entered.wait(1)
    release.set()
    deadline = time.time() + 2
    while state._startup_refreshing and time.time() < deadline:
        time.sleep(0.01)
    assert calls["n"] == 2 and not state._startup_refreshing


# ---- 14. CLI micro-UX: NO_COLOR & expanded --json support ----

def test_no_color_and_expanded_json_modes(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.setenv("NO_COLOR", "1")
    from rich.console import Console
    c = Console()
    try:
        out.setup(["yuma", "events", "--json"], [c])
        assert c.no_color is True
        assert out.is_json()
        res = CliRunner().invoke(app, ["events"])
        assert res.exit_code == 0, res.output
        payload = json.loads(res.output.strip())
        assert payload["ok"] is True and payload["events"] == []
    finally:
        out._base = "human"
        out.set_mode("human")
