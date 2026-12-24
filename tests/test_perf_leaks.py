"""Speed and growth guards: one /proc scan per pass, compact clean plans, bounded logs and history,
and no file-descriptor, thread or memory leak across repeated ticks, cleans and snapshots."""
import gc
import os
import sqlite3
import threading
import time
import tracemalloc

import pytest

from yuma import cleaner, devcache, owners
from yuma.actions import apply_policy
from yuma.cleaner import CleanPlan, PlanItems, clean_target
from yuma.policy import Policy, Rule
from yuma.snapshot import FamilyStat, Snapshot, take_snapshot
from yuma.store import Store
from yuma.targets import Target
from yuma.watch import rotate_log, tick

DAY = 86400
OLD = time.time() - 10 * DAY
LINUX_PROC = owners.IS_LINUX
ROUNDS = 30


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))


def _old_file(path, data=b"x" * 64):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (OLD, OLD))
    return path


def _entries(root, n, files=3):
    for i in range(n):
        for j in range(files):
            _old_file(root / f"webscout-{i}" / f"f{j}.bin")


def _counting_scan(monkeypatch, result=None):
    calls = []

    def fake(proc_root="/proc", skip_pid=None, prefixes=None):
        calls.append(prefixes)
        return dict(result or {})

    monkeypatch.setattr(owners, "scan_proc", fake)
    return calls


# --- one /proc scan per pass ---------------------------------------------------------------------

def test_cover_dirs_collapses_thousands_of_files_to_their_folders():
    files = [f"/t/run-{i}/sub/f{j}" for i in range(500) for j in range(8)]
    cover = owners.cover_dirs(files)
    assert len(cover) <= owners.COVER_LIMIT
    assert all(any(f.startswith(c) for c in cover) for f in files)
    assert owners.cover_dirs(["/a/b/x", "/a/b/c/y", "/a/bc/z"]) == ["/a/b", "/a/bc"]


@pytest.mark.skipif(not LINUX_PROC, reason="the /proc open-file index is Linux only")
def test_policy_pass_scans_proc_once_not_once_per_entry(tmp_path, monkeypatch):
    root = tmp_path / "t"
    _entries(root, 60)
    calls = _counting_scan(monkeypatch)
    pol = Policy(rules=[Rule("webscout-*", age_days=1, mode="delete")])
    rep = apply_policy(pol, [str(root)], None, dry_run=False)
    assert rep.files == 180
    assert 1 <= len(calls) <= 2, f"{len(calls)} /proc scans for one pass"
    assert all(len(p) <= 2 * owners.COVER_LIMIT for p in calls)


@pytest.mark.skipif(not LINUX_PROC, reason="the /proc open-file index is Linux only")
def test_tick_scans_proc_a_bounded_number_of_times(tmp_path, monkeypatch):
    root = tmp_path / "t"
    _entries(root, 60)
    calls = _counting_scan(monkeypatch)
    pol = Policy(rules=[Rule("webscout-*", age_days=1, mode="delete")], idle_minutes=0, min_gain_mb=0)
    with Store(tmp_path / "x.db") as store:
        tick(pol, store, roots=[str(root)], force=True, idle_fn=lambda: 1e6, procs_fn=lambda: [],
             quarantine_base=tmp_path / "q")
    assert not any(root.glob("webscout-*/*.bin"))
    assert len(calls) <= 3, f"{len(calls)} /proc scans for one tick"


@pytest.mark.skipif(not LINUX_PROC, reason="the /proc open-file index is Linux only")
def test_shared_index_still_protects_a_file_in_use(tmp_path, monkeypatch):
    root = tmp_path / "t"
    _entries(root, 5)
    held = root / "webscout-3" / "f1.bin"
    st = os.stat(held)
    _counting_scan(monkeypatch, {(st.st_dev, st.st_ino): {(4242, "app")}})
    pol = Policy(rules=[Rule("webscout-*", age_days=1, mode="delete")])
    rep = apply_policy(pol, [str(root)], None, dry_run=False)
    assert held.exists() and rep.files == 14 and rep.locked == 1


@pytest.mark.skipif(not LINUX_PROC, reason="the /proc open-file index is Linux only")
def test_shared_index_is_rebuilt_when_old_or_not_covering(tmp_path, monkeypatch):
    calls = _counting_scan(monkeypatch)
    a, b = str(tmp_path / "a"), str(tmp_path / "b")
    with owners.shared_index([a], max_age_s=60):
        owners.open_file_index(prefixes=owners.dir_prefixes([a + "/x"]))
        owners.open_file_index(prefixes=owners.dir_prefixes([a + "/y"]))
        assert len(calls) == 1
        owners.open_file_index(prefixes=owners.dir_prefixes([b]))  # outside what was scanned
        assert len(calls) == 2
    with owners.shared_index([a], max_age_s=0):
        owners.open_file_index(prefixes=owners.dir_prefixes([a]))
        time.sleep(0.01)
        owners.open_file_index(prefixes=owners.dir_prefixes([a]))
        assert len(calls) == 4
    owners.open_file_index(prefixes=owners.dir_prefixes([a]))  # no shared block: always fresh
    assert len(calls) == 5


def test_mapped_paths_reads_only_matching_lines(tmp_path):
    maps = tmp_path / "maps"
    maps.write_bytes(
        b"7f00-7f01 r--p 00000000 08:01 11 /usr/lib/libc.so.6\n"
        b"7f01-7f02 r--p 00000000 08:01 12 /tmp/t/model with space.bin\n"
        b"7f02-7f03 r--p 00000000 08:01 13 /tmp/t/gone.bin (deleted)\n"
        b"7f03-7f04 rw-p 00000000 00:00 0 [heap]\n")
    assert owners._mapped_paths(str(maps), ("/tmp/t",)) == {"/tmp/t/model with space.bin"}
    assert owners._mapped_paths(str(maps), ("/nowhere",)) == set()


# --- compact clean plans -------------------------------------------------------------------------

def test_plan_items_round_trip_and_odd_items():
    items = [(os.path.join("d", f"f{i}"), i, i % 2 == 0, 7, 1000 + i, (7, 5), 10**18 + i) for i in range(5)]
    odd = [("loose", 1, False, 0, 2**130, None, 3), (os.path.join("d", "neg"), 2, True, 1, 2, None, -5)]
    p = PlanItems(items + odd)
    assert len(p) == 7 and list(p) == items + odd and p == items + odd
    p.clear()
    assert len(p) == 0 and p == []


def test_plan_items_are_much_smaller_than_tuples():
    n = 20_000

    def item(i):
        return (os.path.join("tmp", f"folder-{i // 200}", f"file-{i}.tmp"), 4096, False, 66306, 10**7 + i,
                (66306, 10 + i // 200), 1733000000123456789 + i)

    tracemalloc.start()
    plain = [item(i) for i in range(n)]
    plain_bytes = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    del plain
    tracemalloc.start()
    compact = PlanItems()
    for i in range(n):
        compact.append(item(i))
    compact_bytes = tracemalloc.get_traced_memory()[0]
    tracemalloc.stop()
    assert compact_bytes * 2 < plain_bytes, (compact_bytes / n, plain_bytes / n)


def test_plan_collected_and_executed_through_compact_items(tmp_path):
    root = tmp_path / "t"
    _entries(root, 3)
    target = Target("t", [str(root)], "", literal=True)
    plan = CleanPlan()
    pre = clean_target(target, 1, dry_run=True, collect_plan=plan)
    assert isinstance(plan.items, PlanItems) and len(plan.items) == pre.deleted == 9
    res = clean_target(target, 1, dry_run=False, plan=plan)
    assert res.deleted == 9 and not res.rewalked and not any(root.glob("*/*.bin"))


# --- cache sizes ---------------------------------------------------------------------------------

def test_cache_sizes_are_reused_within_the_ttl(tmp_path, monkeypatch):
    folder = tmp_path / "models"
    _old_file(folder / "a" / "w.bin", b"x" * 5000)
    c = devcache.DevCache("models", "none", [], str(folder), report_only=True)
    walks = []
    real = devcache.tree_stats
    monkeypatch.setattr(devcache, "tree_stats", lambda *a, **k: walks.append(a) or real(*a, **k))
    first = devcache.survey([c], max_age_s=3600)[0].bytes
    assert devcache.survey([c], max_age_s=3600)[0].bytes == first and len(walks) == 1
    devcache.survey([c])  # the default always measures
    assert len(walks) == 2
    time.sleep(0.01)
    _old_file(folder / "b.bin", b"y" * 5000)  # the folder's own mtime moves
    assert devcache.survey([c], max_age_s=3600)[0].bytes > first and len(walks) == 3


# --- bounded logs and history --------------------------------------------------------------------

def test_watch_log_rotates_past_its_limit(tmp_path):
    log = tmp_path / "watch.log"
    log.write_bytes(b"x" * 100)
    assert not rotate_log(log, max_bytes=1000) and log.exists()
    log.write_bytes(b"x" * 2000)
    (tmp_path / "watch.log.1").write_bytes(b"older")
    assert rotate_log(log, max_bytes=1000)
    assert not log.exists() and (tmp_path / "watch.log.1").stat().st_size == 2000
    assert not rotate_log(tmp_path / "missing.log")


def _fams(n):
    return {f"fam{i}": FamilyStat(f"fam{i}", 1, 1, 1, 0.0, 0.0, "x") for i in range(n)}


def test_prune_thins_old_snapshots_and_keeps_recent_detail(tmp_path):
    now = time.time()
    with Store(tmp_path / "h.db") as store:
        for k in range(20 * 96):  # 20 days of 15-minute ticks, a full one every hour
            store.add_snapshot(Snapshot(ts=now - k * 900, full=k % 4 == 0, families=_fams(3)))
        store.prune(now=now)
        recent = store.snapshots(since=now - Store.DETAIL_DAYS * DAY + 900)
        old = [s for s in store.snapshots(since=0) if s.ts < now - Store.DETAIL_DAYS * DAY]
        assert len(recent) >= Store.DETAIL_DAYS * 96 - 2
        buckets = {int(s.ts // Store.THIN_S) for s in old}
        assert len(old) == len(buckets)
        # a full snapshot is kept wherever its 6-hour bucket had one; only a bucket the series cuts short
        # (the oldest, depending on when the test runs) can lack one and keeps a quick tick instead
        had_full = {int((now - k * 900) // Store.THIN_S) for k in range(0, 20 * 96, 4)}
        assert all(s.full for s in old if int(s.ts // Store.THIN_S) in had_full)
        assert all(len(s.families) == 3 for s in old)
        rows = store.db.execute("SELECT COUNT(*) FROM family_stats").fetchone()[0]
        assert rows == 3 * store.db.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]


def test_new_database_gets_incremental_vacuum(tmp_path):
    with Store(tmp_path / "new.db") as store:
        assert store.db.execute("PRAGMA auto_vacuum").fetchone()[0] == 2


def test_prune_converts_a_legacy_database_and_shrinks_it(tmp_path):
    path = tmp_path / "legacy.db"
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")  # the old order: WAL first left auto_vacuum at NONE
    db.close()
    now = time.time()
    with Store(path) as store:
        assert store.db.execute("PRAGMA auto_vacuum").fetchone()[0] == 0
        for k in range(300):
            store.add_snapshot(Snapshot(ts=now - 100 * DAY - k, full=True, families=_fams(50)))
        store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        big = os.path.getsize(path)
        store.prune(now=now)
        store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        assert store.db.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
        assert os.path.getsize(path) < big / 2
        for k in range(300):
            store.add_snapshot(Snapshot(ts=now - 100 * DAY - k, full=True, families=_fams(50)))
        store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        big = os.path.getsize(path)
        store.prune(now=now)  # incremental from now on
        store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        assert os.path.getsize(path) < big / 2


# --- leaks ---------------------------------------------------------------------------------------

def _handles() -> int:
    if os.path.isdir("/proc/self/fd"):
        return len(os.listdir("/proc/self/fd"))
    import psutil

    p = psutil.Process()
    return p.num_handles() if hasattr(p, "num_handles") else p.num_fds()


def test_no_descriptor_thread_or_memory_leak_across_repeated_work(tmp_path, monkeypatch):
    root = tmp_path / "t"
    root.mkdir()
    monkeypatch.setattr(owners, "scan_proc", lambda *a, **k: {})
    monkeypatch.setattr(owners, "mac_scan", lambda *a, **k: {})
    pol = Policy(rules=[Rule("webscout-*", age_days=1, mode="delete")], idle_minutes=0, min_gain_mb=0)
    store = Store(tmp_path / "w.db")
    target = Target("t", [str(root)], "", literal=True)
    counter = iter(range(10**6))

    def populate():
        # a fixed set of names, plain os calls: unique names would grow pathlib's interned strings
        # and fill the (bounded) family cache, which is the test's memory, not yuma's
        for _ in range(3):
            d = os.path.join(str(root), f"webscout-{next(counter) % 6}")
            os.makedirs(d, exist_ok=True)
            for j in range(10):
                f = os.path.join(d, f"f{j}")
                with open(f, "wb") as fh:
                    fh.write(b"x" * 64)
                os.utime(f, (OLD, OLD))

    def one_round():
        populate()
        tick(pol, store, roots=[str(root)], force=True, idle_fn=lambda: 1e6, procs_fn=lambda: [],
             quarantine_base=tmp_path / "q")
        populate()
        plan = CleanPlan()
        clean_target(target, 1, dry_run=True, collect_plan=plan)
        clean_target(target, 1, dry_run=False, plan=plan)
        populate()
        take_snapshot([str(root)])

    try:
        for _ in range(3):
            one_round()  # warm caches, lazy imports, the sqlite page cache
        gc.collect()
        fds, threads = _handles(), threading.active_count()
        tracemalloc.start()
        base = tracemalloc.get_traced_memory()[0]
        before = tracemalloc.take_snapshot()
        for _ in range(ROUNDS):
            one_round()
        gc.collect()
        grown = tracemalloc.get_traced_memory()[0] - base
        yuma_dir = os.path.dirname(cleaner.__file__)
        # yuma's own lines: CPython's interned-string table resizing (pathlib interns path parts) is
        # a one-off allocation of a few hundred KB credited to pathlib, not memory yuma keeps
        ours = sum(d.size_diff for d in tracemalloc.take_snapshot().compare_to(before, "filename")
                   if d.traceback[0].filename.startswith(yuma_dir))
        tracemalloc.stop()
        assert _handles() <= fds + 1, "file descriptors leak"
        assert threading.active_count() <= threads, "threads leak"
        assert not gc.garbage
        assert ours < 128 * 1024, f"yuma's memory grew {ours / 1024:.0f} KB over {ROUNDS} rounds"
        assert grown < 4 * 1024**2, f"Python memory grew {grown / 1024:.0f} KB over {ROUNDS} rounds"
    finally:
        store.close()
