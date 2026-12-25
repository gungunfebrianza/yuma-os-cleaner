"""Regression tests for performance and data-protection improvements:
- Non-TTY stderr progress heartbeats and phase updates
- Parallel package-cache clears, atomic cache_sizes invalidation, per-tool breakdown & caveats
- Lock/DB guard files in folder_stats (eliminating the newest-N blind spot)
- Tightened Windows identity verification (ctime, mtime, logical size) in CleanPlan & plans.py
"""
import io
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yuma import cleaner, devcache, live, out, plans
from yuma.cleaner import CleanPlan, PlanItems, clean_target
from yuma.cli import app
from yuma.devcache import CacheStatus, ClearResult, DevCache
from yuma.targets import Target

OLD = time.time() - 30 * 86400


def _mk(path: Path, content: str = "x", mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.utime(path, (mtime, mtime))
    return path


# --- 1. Non-TTY stderr progress milestones -----------------------------------------------------

def test_non_tty_status_silent_when_fast():
    buf = io.StringIO()
    with out._NonTtyStatus("Quick step...", delay_s=0.5, interval_s=0.5, stream=buf) as st:
        st.update("Still quick...")
    assert buf.getvalue() == ""


def test_non_tty_status_emits_and_announces_phase_changes_when_slow():
    buf = io.StringIO()
    with out._NonTtyStatus("Phase 1...", delay_s=0.02, interval_s=0.5, stream=buf) as st:
        time.sleep(0.08)
        st.update("Phase 2...")
    text = buf.getvalue()
    assert "yuma: Phase 1..." in text
    assert "yuma: Phase 2..." in text


def test_lazy_console_respects_yuma_progress_env(monkeypatch):
    monkeypatch.setenv("YUMA_PROGRESS", "0")
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    c = out.LazyConsole()
    st = c.status("Working...")
    assert not isinstance(st, out._NonTtyStatus)


# --- 2. Parallel package-cache clears & per-tool breakdown -------------------------------------

def test_clear_many_runs_in_parallel_and_preserves_order(monkeypatch):
    barrier = threading.Barrier(2, timeout=2.0)

    def fake_clear(status: CacheStatus, *, pre_bytes: int | None = None) -> ClearResult:
        # Both workers must reach the barrier concurrently; sequential execution would time out.
        barrier.wait()
        return ClearResult(status.cache.name, status.bytes, 0, True, f"cleared {status.cache.name}")

    monkeypatch.setattr(devcache, "clear", fake_clear)
    a = CacheStatus(DevCache("alpha", "t", [], "/a"), "/a", 100, "/bin/t")
    b = CacheStatus(DevCache("beta", "t", [], "/b"), "/b", 200, "/bin/t")
    seen: list[str] = []
    results = devcache.clear_many([a, b], max_workers=2, on_done=lambda s, _r: seen.append(s.cache.name))
    assert [r.name for r in results] == ["alpha", "beta"]
    assert [r.freed for r in results] == [100, 200]
    assert set(seen) == {"alpha", "beta"}


def test_invalidate_size_concurrent_is_atomic(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    devcache._save_sizes({"k1": [10, time.time(), 1.0], "k2": [20, time.time(), 1.0], "keep": [30, time.time(), 1.0]})
    t1 = threading.Thread(target=devcache.invalidate_size, args=("k1",))
    t2 = threading.Thread(target=devcache.invalidate_size, args=("k2",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    remaining = devcache._load_sizes()
    assert set(remaining) == {"keep"}


def test_rescue_reports_partial_cache_caveat_and_per_tool_breakdown(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setenv("TEMP", str(temp))
    monkeypatch.setenv("TMP", str(temp))
    monkeypatch.setenv("TMPDIR", str(temp))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))

    c1_dir = tmp_path / "c1"
    c2_dir = tmp_path / "c2"
    _mk(c1_dir / "pkg" / "a.bin", "a" * 500)
    _mk(c2_dir / "pkg" / "b.bin", "b" * 300)
    script = "import shutil, sys; shutil.rmtree(sys.argv[1] + '/pkg')"
    monkeypatch.setattr(devcache, "CACHES", {
        "c1": DevCache("c1", sys.executable, ["-c", script, str(c1_dir)], str(c1_dir), partial_clear=True),
        "c2": DevCache("c2", sys.executable, ["-c", script, str(c2_dir)], str(c2_dir), partial_clear=False),
    })

    plan_res = CliRunner().invoke(app, ["rescue", "--skip", "stale,temp,scratch,builds"])
    assert plan_res.exit_code == 0, plan_res.output
    assert "package caches (up to): c1, c2" in plan_res.output

    exec_res = CliRunner().invoke(app, ["rescue", "--skip", "stale,temp,scratch,builds", "--execute", "--yes"])
    assert exec_res.exit_code == 0, exec_res.output
    assert "c1 500.0 B" in exec_res.output and "c2 300.0 B" in exec_res.output


def test_caches_json_includes_per_cache_freed(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    c1_dir = tmp_path / "c1"
    _mk(c1_dir / "pkg" / "a.bin", "a" * 400)
    script = "import shutil, sys; shutil.rmtree(sys.argv[1] + '/pkg')"
    monkeypatch.setattr(devcache, "CACHES", {
        "c1": DevCache("c1", sys.executable, ["-c", script, str(c1_dir)], str(c1_dir)),
    })
    monkeypatch.setattr(out, "_base", "json")
    res = CliRunner().invoke(app, ["caches", "--execute", "--yes"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["freed"] == 400
    assert data["per_cache"] == {"c1": 400}


# --- 3. Lock & database file guarding in folder_stats ------------------------------------------

def test_folder_stats_includes_older_lock_and_db_files(tmp_path):
    root = tmp_path / "app-temp"
    lock_file = _mk(root / "app.lock", "1", mtime=OLD - 1000)
    db_file = _mk(root / "sub" / "state.sqlite3", "db", mtime=OLD - 900)
    wal_file = _mk(root / "sub" / "state.sqlite3-wal", "wal", mtime=OLD - 800)
    for i in range(15):
        _mk(root / f"out_{i:02d}.tmp", "x", mtime=OLD + i * 10)

    fs = live.folder_stats(str(root), depth=1, keep_newest=5, track_parts=False)
    assert str(lock_file) in fs.newest_files
    assert str(db_file) in fs.newest_files
    assert str(wal_file) in fs.newest_files
    # Newest 5 regular files are still present too.
    assert str(root / "out_14.tmp") in fs.newest_files
    assert len(fs.newest_files) == 8


def test_folder_stats_caps_guard_files_and_respects_zero_keep(tmp_path):
    root = tmp_path / "many-locks"
    for i in range(live.GUARD_MAX + 10):
        _mk(root / f"f_{i:02d}.lock", "x", mtime=OLD + i)

    fs = live.folder_stats(str(root), depth=1, keep_newest=2, track_parts=False)
    assert len(fs.newest_files) <= live.GUARD_MAX + 2
    assert str(root / f"f_{live.GUARD_MAX + 9:02d}.lock") in fs.newest_files

    fs_zero = live.folder_stats(str(root), depth=1, keep_newest=0, track_parts=False)
    assert fs_zero.newest_files == []


# --- 4. Tightened Windows identity verification & 9-tuple PlanItems ----------------------------

def test_plan_items_round_trip_9_tuples_and_mixed():
    items7 = [(os.path.join("d", "a.tmp"), 10, False, 1, 2, None, 100)]
    items9 = [(os.path.join("d", "b.tmp"), 20, True, 1, 3, None, 200, 300, 20)]
    p = PlanItems(items7 + items9)
    assert len(p) == 2
    assert list(p) == items7 + items9


def test_plans_round_trip_preserves_9_tuple_temp_items(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    root = tmp_path / "temp"
    f = _mk(root / "old.tmp", "hello world", mtime=OLD)
    plan = CleanPlan()
    clean_target(Target("temp", [str(root)], "", literal=True), min_age_days=1, dry_run=True, collect_plan=plan)
    assert len(plan.items) == 1
    first = next(iter(plan.items))
    assert len(first) == 9
    assert first[8] == len("hello world")

    pid = plans.save(params={"idle_hours": 6, "min_age_days": 1}, steps=[("temp", "t", first[1])],
                     stale=[], temp_plan=plan, temp_ex=[], sessions=[], builds=[], caches=[], left=[])
    loaded = plans.load(pid)
    reloaded = next(iter(loaded["temp"].items))
    assert reloaded == first
    assert f.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific _remove_one_nt identity checks")
def test_windows_refuses_file_modified_in_place_with_backdated_mtime(tmp_path, monkeypatch):
    root = tmp_path / "scan_root"
    f = _mk(root / "a.tmp", "original", mtime=OLD)
    monkeypatch.setenv("YUMA_TEST_WIN_ID", str(root))
    target = Target("t", ["$YUMA_TEST_WIN_ID"], "")
    plan = CleanPlan()
    clean_target(target, 7, dry_run=True, collect_plan=plan)

    # Rewrite with different content AND backdate mtime so it still looks older than cutoff.
    f.write_text("rewritten with different size", encoding="utf-8")
    os.utime(f, (OLD, OLD))

    res = clean_target(target, 7, dry_run=False, plan=plan)
    assert f.exists()
    assert res.deleted == 0 and res.skipped_locked == 1
    assert "modified or replaced" in res.locked_top[0]["reason"]


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific _remove_one_nt identity checks")
def test_windows_refuses_file_with_shifted_mtime_same_size(tmp_path, monkeypatch):
    root = tmp_path / "scan_root"
    f = _mk(root / "b.tmp", "abcd", mtime=OLD)
    monkeypatch.setenv("YUMA_TEST_WIN_ID2", str(root))
    target = Target("t", ["$YUMA_TEST_WIN_ID2"], "")
    plan = CleanPlan()
    clean_target(target, 7, dry_run=True, collect_plan=plan)

    # Same size, slightly different old mtime (still older than 7-day cutoff).
    f.write_text("wxyz", encoding="utf-8")
    os.utime(f, (OLD + 60, OLD + 60))

    res = clean_target(target, 7, dry_run=False, plan=plan)
    assert f.exists()
    assert res.deleted == 0 and res.skipped_locked == 1
    assert "modified or replaced" in res.locked_top[0]["reason"]


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific _remove_one_nt identity checks")
def test_windows_refuses_file_with_changed_ctime(tmp_path):
    f = _mk(tmp_path / "c.tmp", "same", mtime=OLD)
    st = os.lstat(f)
    # Simulate a different creation time recorded during scan.
    item = (str(f), st.st_size, False, st.st_dev, st.st_ino, None, st.st_ctime_ns - 1_000_000, st.st_mtime_ns, st.st_size)
    status, _p, _sz, detail = cleaner._remove_one(item, None, "t", cutoff=time.time() - 86400)
    assert status == "locked" and "replaced" in detail and f.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific _remove_one_nt cutoff ordering")
def test_windows_revived_file_still_reports_skipped_age(tmp_path, monkeypatch):
    root = tmp_path / "scan_root"
    f = _mk(root / "revived.tmp", "old", mtime=OLD)
    monkeypatch.setenv("YUMA_TEST_WIN_ID3", str(root))
    target = Target("t", ["$YUMA_TEST_WIN_ID3"], "")
    plan = CleanPlan()
    clean_target(target, 7, dry_run=True, collect_plan=plan)

    # Touch to now (> cutoff): must still classify as skipped_age, not locked.
    f.write_text("freshly written now", encoding="utf-8")
    res = clean_target(target, 7, dry_run=False, plan=plan)
    assert f.exists()
    assert res.deleted == 0 and res.skipped_age == 1 and res.skipped_locked == 0


# --- 5. Unreadable (Access Denied) temp folders ------------------------------------------------

def test_unreadable_folder_not_cached_not_planned_and_reported(tmp_path, monkeypatch):
    from yuma import foldercache, stale

    temp = tmp_path / "temp"
    ok_dir = temp / "ok-stale"
    denied_dir = temp / "denied-folder"
    _mk(ok_dir / "a.bin", "x" * 100, mtime=OLD)
    os.utime(ok_dir, (OLD, OLD))
    denied_dir.mkdir(parents=True)
    os.utime(denied_dir, (OLD, OLD))

    real_scandir = live._scandir_stat

    def fake_scandir(p: str):
        if os.path.normcase(p) == os.path.normcase(str(denied_dir)):
            raise PermissionError(13, "Access is denied", p)
        return real_scandir(p)

    monkeypatch.setattr(live, "_scandir_stat", fake_scandir)
    monkeypatch.setenv("TEMP", str(temp))
    monkeypatch.setenv("TMP", str(temp))
    monkeypatch.setenv("TMPDIR", str(temp))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))

    fc = foldercache.FolderCache(tmp_path / "fc.json.gz")
    folders = stale.find_folders([str(temp)], cache=fc)
    by_name = {f.name: f for f in folders}
    assert by_name["denied-folder"].unreadable is True
    assert by_name["ok-stale"].unreadable is False
    # Unreadable folder must never be stored in FolderCache
    assert str(denied_dir) not in fc.fresh
    assert str(ok_dir) in fc.fresh

    stale_f, busy_f = stale.split(folders, 6, [], check_users=False)
    assert [f.name for f in stale_f] == ["ok-stale"]
    assert any(f.name == "denied-folder" and f.unreadable for f in busy_f)

    # Rescue plan should exclude denied-folder from stale and list it under Stays
    plan_res = CliRunner().invoke(app, ["rescue", "--skip", "caches,builds,scratch,temp"])
    assert plan_res.exit_code == 0, plan_res.output
    assert "1 temp folder(s) idle" in plan_res.output
    assert "1 temp folder(s) unreadable (access denied; run elevated" in plan_res.output

    # Status JSON reports unreadable_folders count
    monkeypatch.setattr(out, "_base", "json")
    st_res = CliRunner().invoke(app, ["status"])
    assert st_res.exit_code == 0, st_res.output
    data = json.loads(st_res.output)
    assert data["temp"]["unreadable_folders"] == 1
    assert data["temp"]["stale_folders"] == 1


# --- 6. Thread- and process-safe blocking state_lock -------------------------------------------

def test_state_lock_serializes_concurrent_threads(tmp_path, monkeypatch):
    from yuma import fsio

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    active = 0
    max_active = 0
    results: list[bool] = []
    guard = threading.Lock()

    def worker():
        nonlocal active, max_active
        with fsio.state_lock("concurrent_unit_test") as ok:
            with guard:
                results.append(ok)
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.05)
            with guard:
                active -= 1

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [True, True, True, True]
    assert max_active == 1


# --- 7. Instant LiveState.shutdown() mid-sample ------------------------------------------------

def test_live_state_shutdown_interrupts_mid_sample(tmp_path):
    from yuma import policy, serve
    from yuma.snapshot import Snapshot
    from yuma.store import Store

    entered = threading.Event()
    later_phase_ran = False

    def slow_mem():
        entered.set()
        time.sleep(0.05)
        return [], {}, {}

    st = serve.LiveState(
        policy.Policy(), roots=[str(tmp_path)], interval=30,
        snapshot_fn=lambda *a, **k: Snapshot(ts=time.time(), full=False),
        procs_fn=lambda: [], store_factory=lambda: Store(tmp_path / "s.db"),
        memory_fn=slow_mem,
    )

    def fail_health(*_a, **_k):
        nonlocal later_phase_ran
        later_phase_ran = True

    st._refresh_health = fail_health
    t = threading.Thread(target=st.run, daemon=True)
    t.start()
    assert entered.wait(timeout=2.0)
    t0 = time.monotonic()
    st.shutdown()
    t.join(timeout=1.5)
    assert not t.is_alive()
    assert time.monotonic() - t0 < 1.0
    assert not later_phase_ran


# --- 8. Review hardening regressions -----------------------------------------------------------

def test_state_lock_raises_on_timeout_and_never_leaks_thread_lock(tmp_path, monkeypatch):
    from yuma import fsio

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    held = threading.Event()
    release = threading.Event()

    def holder():
        with fsio.state_lock("timeout_test", wait_s=1.0):
            held.set()
            release.wait(timeout=2.0)

    t = threading.Thread(target=holder)
    t.start()
    try:
        assert held.wait(timeout=2.0)
        entered = False
        with pytest.raises(fsio.LockTimeoutError):
            with fsio.state_lock("timeout_test", wait_s=0.05):
                entered = True
        assert not entered
    finally:
        release.set()
        t.join(timeout=2.0)

    # Simulate an OSError when opening the lock file: thread lock must be released cleanly.
    bad_parent = tmp_path / "not_a_dir"
    bad_parent.write_text("file blocking mkdir", encoding="utf-8")
    tlock = threading.Lock()
    bad_lock = fsio.ProcessLock(bad_parent / "sub" / "x.lock", wait_s=0.05, thread_lock=tlock, strict=True)
    assert bad_lock.acquire() is False
    assert tlock.acquire(blocking=False) is True
    tlock.release()


def test_partial_unreadable_folder_with_no_readable_files_marked_unreadable(tmp_path, monkeypatch):
    root = tmp_path / "partial"
    denied_sub = root / "restricted"
    denied_sub.mkdir(parents=True)
    os.utime(root, (OLD, OLD))
    os.utime(denied_sub, (OLD, OLD))

    real_scandir = live._scandir_stat

    def fake_scandir(p: str):
        if os.path.normcase(p) == os.path.normcase(str(denied_sub)):
            raise PermissionError(13, "Access is denied", p)
        return real_scandir(p)

    monkeypatch.setattr(live, "_scandir_stat", fake_scandir)
    fs = live.folder_stats(str(root), depth=1, keep_newest=4, track_parts=False)
    assert fs.unreadable_dirs == 1
    assert fs.unreadable is True


def test_lazy_console_status_stays_lazy_and_strips_rich_markup(monkeypatch):
    monkeypatch.delenv("YUMA_PROGRESS", raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    c = out.LazyConsole()
    st = c.status("[bold]Working[/bold] [failed]...")
    assert isinstance(st, out._NonTtyStatus)
    assert object.__getattribute__(c, "_real") is None  # rich Console never instantiated
    assert st._message == "Working [failed]..."
    st.update("[dim]Next step[/dim]")
    assert st._message == "Next step"


def test_process_snapshot_capture_respects_stop_event():
    from yuma.inventory import ProcessSnapshot

    stop = threading.Event()
    stop.set()
    snap = ProcessSnapshot.capture(stop=stop)
    assert snap.procs == []


# --- 9. Second hardening pass regressions ------------------------------------------------------

def test_live_state_does_not_leak_store_if_stopped_during_process_snapshot(tmp_path, monkeypatch):
    from yuma import inventory, policy, procs, serve
    from yuma.snapshot import Snapshot

    store_opened = False

    def fake_store():
        nonlocal store_opened
        store_opened = True
        raise AssertionError("store should not be opened when stopped during ProcessSnapshot.capture()")

    st = serve.LiveState(
        policy.Policy(), roots=[str(tmp_path)], interval=30,
        snapshot_fn=lambda *a, **k: Snapshot(ts=time.time(), full=False),
        procs_fn=procs.list_procs, store_factory=fake_store,
    )

    def stop_during_capture(cls, *, stop=None):
        st.stop.set()
        return inventory.ProcessSnapshot(ts=time.time(), procs=[])

    monkeypatch.setattr(inventory.ProcessSnapshot, "capture", classmethod(stop_during_capture))
    st.sample_once()
    assert not store_opened


def test_matcher_root_anchored_literal_does_not_match_nested_or_glob():
    m = cleaner.Matcher(["\\logs", "\\tmp[1]"])
    assert m.match("logs", "logs") is True
    assert m.match("project\\logs", "logs") is False
    assert m.match("tmp[1]", "tmp[1]") is True
    assert m.match("tmp1", "tmp1") is False


def test_fsio_thread_lock_registry_is_weak_referenced(tmp_path, monkeypatch):
    import gc
    from yuma import fsio

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    lock = fsio.state_lock("ephemeral_weak_test")
    key = os.path.normcase(os.path.abspath(str(lock.path)))
    assert key in fsio._THREAD_LOCKS
    del lock
    gc.collect()
    assert key not in fsio._THREAD_LOCKS


def test_strip_markup_handles_bare_closing_tag():
    assert out._strip_markup("[bold]Hello[/] [failed]") == "Hello [failed]"


def test_clean_lock_timeout_skips_purge_before_failing(tmp_path, monkeypatch):
    from yuma import cli as cli_mod, fsio

    temp = tmp_path / "temp"
    _mk(temp / "old.tmp", "x" * 100, mtime=OLD)
    monkeypatch.setenv("TEMP", str(temp))
    monkeypatch.setenv("TMP", str(temp))
    monkeypatch.setenv("TMPDIR", str(temp))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))

    purged = False

    def fake_purge(*_a, **_k):
        nonlocal purged
        purged = True
        return 0, 0

    class BusyLock:
        def acquire_wait(self, timeout_s: float = 10.0, poll_s: float = 0.05) -> bool:
            return False

        def release(self) -> None:
            pass

    monkeypatch.setattr(cli_mod, "purge", fake_purge)
    monkeypatch.setattr(fsio, "state_lock", lambda *_a, **_k: BusyLock())

    res = CliRunner().invoke(app, ["clean", "--target", "temp", "--execute", "--quarantine", "--yes"])
    assert res.exit_code == 1
    assert "already running" in res.output
    assert not purged
