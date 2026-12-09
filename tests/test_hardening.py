"""Regression tests for the safety and speed hardening: links swapped in after a scan, literal roots
that are links, the per-drive quarantine, no-clobber restore, the dashboard's network guard,
corrupt state files, bounded memory, the shared walk, and Linux support."""
import os
import random
import sys
import string
import threading
import time
from pathlib import Path

import pytest
from fsutil import make_dir_link

from yuma import cleaner, fsio, owners, platforms, quarantine, recent, serve
from yuma.cleaner import CleanPlan, Matcher, clean_target
from yuma.policy import Policy
from yuma.snapshot import FamilyStat, Snapshot
from yuma.store import Store
from yuma.targets import Target

OLD = time.time() - 30 * 86400
POSIX = os.name != "nt"


def _mk(path: Path, content: str = "x", mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.utime(path, (mtime, mtime))
    return path


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = tmp_path / "scan_root"
    r.mkdir()
    monkeypatch.setenv("YUMA_TEST_ROOT", str(r))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    return r


def _target():
    return Target(name="t", paths=["$YUMA_TEST_ROOT"], description="test")


# ---- links ------------------------------------------------------------------------------------

def test_literal_root_that_is_a_link_is_skipped_not_followed(tmp_path):
    victim = tmp_path / "projects"
    keep = _mk(victim / "src" / "main.py", "precious")
    link = tmp_path / "temp" / "foo"
    link.parent.mkdir(exist_ok=True)
    if not make_dir_link(link, victim):
        pytest.skip("cannot create a directory link here")
    res = clean_target(Target("reap", [str(link)], "", literal=True), min_age_days=0, dry_run=False)
    assert keep.exists() and res.deleted == 0
    assert res.skipped_links == 1


def test_temp_variable_that_is_a_link_is_still_followed(tmp_path, monkeypatch):
    real = tmp_path / "real-temp"
    f = _mk(real / "old.tmp")
    link = tmp_path / "temp-link"
    if not make_dir_link(link, real):
        pytest.skip("cannot create a directory link here")
    monkeypatch.setenv("YUMA_LINKED_TEMP", str(link))
    res = clean_target(Target("t", ["$YUMA_LINKED_TEMP"], ""), 7, dry_run=False)
    assert res.deleted == 1 and not f.exists()


def test_glob_match_that_is_a_link_is_skipped(tmp_path, monkeypatch):
    victim = tmp_path / "elsewhere"
    keep = _mk(victim / "data.bin")
    (tmp_path / "profiles").mkdir()
    if not make_dir_link(tmp_path / "profiles" / "Cache", victim):
        pytest.skip("cannot create a directory link here")
    monkeypatch.setenv("YUMA_PROFILES", str(tmp_path / "profiles"))
    clean_target(Target("t", ["$YUMA_PROFILES/*"], ""), 7, dry_run=False)
    assert keep.exists()


@pytest.mark.skipif(not POSIX, reason="the Windows guard is realpath-based; this swaps with a symlink")
def test_parent_folder_swapped_for_a_link_after_the_scan_is_refused(root, tmp_path):
    _mk(root / "x" / "victim.cfg", "temp copy")
    victim_dir = tmp_path / "system"
    victim = _mk(victim_dir / "victim.cfg", "the real one")
    plan = CleanPlan()
    clean_target(_target(), 7, dry_run=True, collect_plan=plan)
    # while the prompt waits: the attacker moves x away and puts a link to the system folder in its place
    os.rename(root / "x", tmp_path / "moved-away")
    os.symlink(victim_dir, root / "x", target_is_directory=True)
    res = clean_target(_target(), 7, dry_run=False, plan=plan)
    assert victim.read_text() == "the real one"
    assert res.deleted == 0 and res.skipped_locked == 1
    assert "link" in res.locked_top[0]["reason"] or "changed" in res.locked_top[0]["reason"]


@pytest.mark.skipif(not POSIX, reason="needs a real directory swap with a different inode")
def test_parent_folder_replaced_by_another_folder_is_refused(root, tmp_path):
    _mk(root / "x" / "a.tmp")
    plan = CleanPlan()
    clean_target(_target(), 7, dry_run=True, collect_plan=plan)
    os.rename(root / "x", tmp_path / "x-old")
    other = _mk(root / "x" / "a.tmp", "someone else's")  # same path, different folder (and file)
    res = clean_target(_target(), 7, dry_run=False, plan=plan)
    assert other.exists() and res.deleted == 0
    assert res.locked_top[0]["reason"] == "folder changed since the scan"


@pytest.mark.skipif(not POSIX, reason="scandir reports no inode on Windows")
def test_file_replaced_after_the_scan_is_refused(root):
    f = _mk(root / "a.tmp", "old")
    plan = CleanPlan()
    clean_target(_target(), 7, dry_run=True, collect_plan=plan)
    os.rename(f, root.parent / "kept")  # keep the old inode alive so the file system cannot reuse its number
    f = _mk(root / "a.tmp", "new file, same name, old mtime")
    res = clean_target(_target(), 7, dry_run=False, plan=plan)
    assert f.exists() and res.locked_top[0]["reason"].startswith("file replaced")


@pytest.mark.skipif(not POSIX, reason="inode reuse is a POSIX file-system behaviour")
def test_reused_inode_number_is_caught_by_ctime(root, monkeypatch):
    f = _mk(root / "a.tmp", "old")
    plan = CleanPlan()
    clean_target(_target(), 7, dry_run=True, collect_plan=plan)
    time.sleep(0.01)
    os.chmod(f, 0o600)  # same inode, new ctime: what a recreated file with a reused number looks like
    res = clean_target(_target(), 7, dry_run=False, plan=plan)
    assert f.exists() and res.locked_top[0]["reason"] == "file replaced or changed since the scan"


@pytest.mark.skipif(not POSIX, reason="dir_fd pruning")
def test_prune_refuses_a_folder_swapped_after_the_scan(root, tmp_path):
    _mk(root / "x" / "f.tmp")
    os.utime(root / "x", (OLD, OLD))
    plan = CleanPlan()
    clean_target(_target(), 7, dry_run=True, collect_plan=plan)
    os.rename(root / "x", tmp_path / "x-away")
    (root / "x").mkdir()  # an empty stranger with the same name
    os.utime(root / "x", (OLD, OLD))
    res = clean_target(_target(), 7, dry_run=False, plan=plan)
    assert (root / "x").exists() and res.pruned_dirs == 0


def test_rewalk_is_flagged(root, monkeypatch):
    monkeypatch.setattr(cleaner, "PLAN_MAX_ITEMS", 1)
    _mk(root / "a.tmp"), _mk(root / "b.tmp")
    plan = CleanPlan()
    clean_target(_target(), 7, dry_run=True, collect_plan=plan)
    assert clean_target(_target(), 7, dry_run=False, plan=plan).rewalked


@pytest.mark.skipif(not POSIX, reason="POSIX permission model")
def test_no_chmod_on_posix_read_only_file_is_still_removed(root, monkeypatch):
    ro = _mk(root / "ro.txt")
    os.chmod(ro, 0o400)
    monkeypatch.setattr(cleaner.os, "chmod", lambda *a, **k: pytest.fail("chmod follows symlinks"))
    res = clean_target(_target(), 7, dry_run=False)
    assert res.deleted == 1 and not ro.exists()


# ---- Linux: open files are in use ---------------------------------------------------------------

@pytest.mark.skipif(not platforms.IS_LINUX, reason="/proc")
def test_linux_open_file_is_in_use_and_named(root):
    f = _mk(root / "busy.log", "y" * 10)
    other = _mk(root / "idle.log")
    with open(f, "rb"):
        res = clean_target(_target(), 7, dry_run=False, workers=1)
    assert f.exists() and not other.exists()
    assert res.locked_top[0]["reason"].startswith("open by ")
    assert f"({os.getpid()})" in res.locked_top[0]["reason"]


@pytest.mark.skipif(not platforms.IS_LINUX, reason="/proc")
def test_owners_map_names_only_the_held_paths(tmp_path):
    a, b = _mk(tmp_path / "a"), _mk(tmp_path / "b")
    with open(a, "rb"):
        got = owners.owners_map([str(a), str(b)])
    assert list(got) == [str(a)] and os.getpid() in [pid for pid, _n in got[str(a)]]


def test_own_only_target_leaves_other_users_files(root, monkeypatch):
    mine = _mk(root / "mine.tmp")
    t = Target("t", ["$YUMA_TEST_ROOT"], "", own_only=True)
    if not hasattr(os, "geteuid"):
        pytest.skip("POSIX ownership")
    monkeypatch.setattr(cleaner.os, "geteuid", lambda: os.stat(mine).st_uid + 1)  # as if someone else
    res = clean_target(t, 7, dry_run=False)
    assert mine.exists() and res.deleted == 0 and res.skipped_excluded == 1


# ---- quarantine ---------------------------------------------------------------------------------

def test_quarantine_on_another_drive_moves_to_that_drive_and_restores(tmp_path, monkeypatch):
    src = _mk(tmp_path / "d" / "big.iso", "data")
    vol = tmp_path / "other-volume"
    q = quarantine.Quarantine(base=tmp_path / "q", run_id="r1")
    q._home_dev = -1  # pretend the quarantine lives on a different drive than the file
    monkeypatch.setattr(quarantine, "_volume_dir_candidates", lambda _p, _d: [str(vol)])
    copies = []
    monkeypatch.setattr(quarantine.shutil, "copyfileobj", lambda *a, **k: copies.append(a))
    with q:
        q.stash("t", str(src), 4)
    stored = vol / quarantine.VOLUME_DIR / "r1" / "files" / "1"
    assert stored.read_text() == "data" and not src.exists() and not copies  # renamed, never copied
    assert quarantine.run_summary(q.run_dir)["bytes"] - quarantine._dir_size(q.run_dir) == 4  # the other drive counts
    restored, problems = quarantine.restore("r1", tmp_path / "q")
    assert restored == 1 and not problems and src.read_text() == "data"
    _mk(src.parent / "again.bin")
    q2 = quarantine.Quarantine(base=tmp_path / "q", run_id="r2")
    q2._home_dev = -1
    with q2:
        q2.stash("t", str(src.parent / "again.bin"), 1)
    extra = vol / quarantine.VOLUME_DIR / "r2"
    old = time.time() - 40 * 86400
    os.utime(q2.run_dir, (old, old))
    runs, _freed = quarantine.purge(14, tmp_path / "q")
    assert runs >= 1 and not extra.exists()


def test_quarantine_refuses_rather_than_copy_across_drives(root, tmp_path, monkeypatch):
    f = _mk(root / "f.bin", "z" * 5)
    q = quarantine.Quarantine(base=tmp_path / "q", run_id="r3")
    q._home_dev = -1
    monkeypatch.setattr(quarantine, "_volume_dir_candidates", lambda _p, _d: [])
    res = clean_target(_target(), 7, dry_run=False, quarantine=q)
    assert f.exists() and res.skipped_locked == 1 and "another drive" in res.locked_top[0]["reason"]


def test_move_no_clobber_never_overwrites(tmp_path):
    src = _mk(tmp_path / "src", "stored")
    dest = _mk(tmp_path / "dest", "created after the exists check")
    with pytest.raises(FileExistsError):
        quarantine._move_no_clobber(str(src), str(dest))
    assert dest.read_text() == "created after the exists check" and src.exists()
    quarantine._move_no_clobber(str(src), str(tmp_path / "new"))
    assert (tmp_path / "new").read_text() == "stored" and not src.exists()


def test_restore_refuses_a_parent_that_became_a_link(tmp_path):
    src = _mk(tmp_path / "t" / "sub" / "f.txt", "q")
    q = quarantine.Quarantine(base=tmp_path / "q", run_id="r4")
    with q:
        q.stash("t", str(src), 1)
    os.rmdir(tmp_path / "t" / "sub")
    elsewhere = tmp_path / "system"
    elsewhere.mkdir()
    if not make_dir_link(tmp_path / "t" / "sub", elsewhere):
        pytest.skip("cannot create a directory link here")
    restored, problems = quarantine.restore("r4", tmp_path / "q")
    assert restored == 0 and "link" in problems[0]
    assert not (elsewhere / "f.txt").exists()


# ---- dashboard ----------------------------------------------------------------------------------

def _state(tmp_path, allow):
    return serve.LiveState(Policy(), roots=[str(tmp_path)], interval=1, allow_changes=allow,
                           snapshot_fn=lambda *a, **k: Snapshot(ts=time.time(), full=False),
                           procs_fn=lambda: [], store_factory=lambda: Store(tmp_path / "s.db"))


def test_allow_changes_refused_off_loopback(tmp_path):
    with pytest.raises(ValueError, match="loopback"):
        serve.make_server(_state(tmp_path, True), "0.0.0.0", 0)
    srv = serve.make_server(_state(tmp_path, False), "0.0.0.0", 0)  # read-only may be shared
    srv.server_close()


@pytest.mark.parametrize("addr,ok", [("127.0.0.1", True), ("127.8.0.1", True), ("::1", True),
                                     ("::ffff:127.0.0.1", True), ("localhost", True), ("192.168.1.5", False),
                                     ("0.0.0.0", False), ("::", False), ("example.com", False)])
def test_is_loopback(addr, ok):
    assert serve.is_loopback(addr) is ok


def test_loopback_host_header_from_the_lan_is_refused():
    class H:
        allowed_hosts = {"localhost", "127.0.0.1", "::1", "mybox"}
        _host_ok = serve._Handler._host_ok

        def __init__(self, host, client):
            self.headers = {"Host": host}
            self.client_address = (client, 5555)

    assert H("localhost:6666", "127.0.0.1")._host_ok()
    assert not H("localhost:6666", "192.168.1.20")._host_ok()  # forged: the LAN cannot be "localhost"
    assert H("mybox:6666", "192.168.1.20")._host_ok()
    assert not H("evil.test", "127.0.0.1")._host_ok()


# ---- state files --------------------------------------------------------------------------------

def test_corrupt_state_raises_and_backup_recovers(tmp_path):
    p = tmp_path / "relocate.json"
    assert fsio.load_json_state(p) == {}
    fsio.save_json_state(p, {"TEMP": "C:\\orig"})
    fsio.save_json_state(p, {"TEMP": "C:\\orig", "TMP": "C:\\orig2"})
    p.write_text("{truncated")
    assert fsio.load_json_state(p) == {"TEMP": "C:\\orig"}  # the .bak of the previous good version
    (tmp_path / "relocate.json.bak").write_text("also bad")
    with pytest.raises(fsio.CorruptStateError):
        fsio.load_json_state(p)


def test_relocate_saved_does_not_read_corrupt_file_as_empty(tmp_path, monkeypatch):
    from yuma import relocate

    monkeypatch.setattr(relocate, "saved_path", lambda: tmp_path / "relocate.json")
    (tmp_path / "relocate.json").write_text("not json")
    with pytest.raises(fsio.CorruptStateError):
        relocate._saved()


# ---- memory and threads -------------------------------------------------------------------------

def test_plan_overflow_drops_paths_and_execute_walks_again(root, monkeypatch):
    monkeypatch.setattr(cleaner, "PLAN_MAX_ITEMS", 3)
    for i in range(7):
        _mk(root / f"f{i}.tmp")
    plan = CleanPlan()
    pre = clean_target(_target(), 7, dry_run=True, collect_plan=plan)
    assert pre.deleted == 7 and plan.overflow and plan.items == []
    res = clean_target(_target(), 7, dry_run=False, plan=plan)
    assert res.deleted == 7


@pytest.mark.parametrize("threads", ["1", "4"])
def test_walker_survives_a_failing_directory(root, monkeypatch, threads):
    monkeypatch.setenv("YUMA_IO_THREADS", threads)
    for d in "abcdef":
        _mk(root / d / "f.tmp")
    real = cleaner._scan_dir

    def flaky(current, *a, **k):
        if current.endswith(os.sep + "c"):
            raise RuntimeError("boom")
        return real(current, *a, **k)

    monkeypatch.setattr(cleaner, "_scan_dir", flaky)
    done = []
    t = threading.Thread(target=lambda: done.append(
        list(cleaner._walk(str(root), Matcher([]), cleaner._WalkStats(), [], 4))))
    t.start()
    t.join(10)
    assert not t.is_alive(), "walk hung after a worker error"
    assert len(done[0]) == 5


def test_many_roots_share_one_walk_and_match_serial(tmp_path, monkeypatch):
    monkeypatch.setenv("YUMA_IO_THREADS", "8")  # force the threaded walk, whatever this OS defaults to
    roots = []
    for i in range(40):
        r = tmp_path / f"stale-{i}"
        _mk(r / "a" / "f.bin", "x" * i)
        roots.append(str(r))
    t = Target("stale", roots, "", literal=True)
    threaded = clean_target(t, 7, dry_run=True, walk_threads=8)
    serial = clean_target(t, 7, dry_run=True, walk_threads=1)
    assert (threaded.deleted, threaded.bytes_freed) == (serial.deleted, serial.bytes_freed) == (40, sum(range(40)))


def test_matcher_sets_agree_with_globs():
    rnd = random.Random(7)
    names = ["".join(rnd.choices(string.ascii_letters + "-_.", k=8)) for _ in range(300)]
    pats = names[:150] + ["build*", "*.LOG", "a\\b", "x/y/*", "claude-[0-9]*"]
    m = Matcher(pats)
    import fnmatch

    def ref(rel, name):
        for p in pats:
            p = p.replace("/", "\\").lower()
            target = rel.lower() if "\\" in p else name.lower()
            if fnmatch.fnmatchcase(target, p):
                return True
        return False

    probes = [(n, n) for n in names] + [("build-1", "build-1"), ("q.log", "q.log"), ("a\\b", "b"),
                                        ("x\\y\\z", "z"), ("claude-1000", "claude-1000"), ("claude", "claude")]
    for rel, name in probes:
        assert m.match(rel, name) == ref(rel, name), (rel, name)


def test_io_threads_policy(monkeypatch):
    monkeypatch.delenv("YUMA_IO_THREADS", raising=False)
    assert platforms.io_threads(8) == (8 if platforms.IS_WINDOWS else 1)
    monkeypatch.setenv("YUMA_IO_THREADS", "3")
    assert platforms.io_threads(8) == 3
    assert platforms.io_threads(1) == 1  # serial requests stay serial
    monkeypatch.setenv("YUMA_IO_THREADS", "junk")
    assert platforms.io_threads(8) == (8 if platforms.IS_WINDOWS else 1)


def test_recent_walk_aggregates_per_worker(tmp_path, monkeypatch):
    monkeypatch.setenv("YUMA_IO_THREADS", "4")
    for i in range(30):
        _mk(tmp_path / f"d{i % 3}" / f"s{i}" / "f.bin", "x" * 10, mtime=time.time())
    _mk(tmp_path / "old.bin", "y", mtime=OLD)
    r = recent.walk(str(tmp_path), hours=1, depth=1, workers=4)
    assert r.files == 30 and r.new_bytes + r.modified_bytes == 300
    assert {k for k, _n, _m, _f in r.top_folders(10)} == {"d0", "d1", "d2"}


# ---- history queries ----------------------------------------------------------------------------

def test_snapshot_totals_and_last_n(tmp_path):
    st = Store(tmp_path / "h.db")
    now = time.time()
    for i in range(30):
        s = Snapshot(ts=now - (30 - i) * 3600, full=i % 2 == 0, free_bytes=100 - i, disk_bytes=1000)
        s.families["a"] = FamilyStat("a", entries=i, files=2 * i, bytes=10 * i)
        s.families["b"] = FamilyStat("b", entries=1, files=1, bytes=5)
        st.add_snapshot(s)
    full = st.snapshots()
    tot = st.snapshots(totals_only=True)
    assert [(s.ts, s.full, s.total_bytes, s.total_files, s.total_entries, s.free_bytes) for s in tot] == \
           [(s.ts, s.full, s.total_bytes, s.total_files, s.total_entries, s.free_bytes) for s in full]
    recent20 = st.snapshots(since=now - 2 * 3600, last_n=20)
    assert len(recent20) == 20 and recent20[-1].ts == full[-1].ts
    st.close()


# ---- Linux bits ---------------------------------------------------------------------------------

def test_gdbus_idle_parse():
    from yuma.watch import parse_gdbus_uint

    assert parse_gdbus_uint("(uint64 672586,)") == 672586
    assert parse_gdbus_uint("Error: no such service") is None


def test_systemd_units_quote_and_schedule(tmp_path):
    from yuma import systemd

    service, timer = systemd.build_units(15, "/opt/my env/bin/python", tmp_path)
    assert 'ExecStart="/opt/my env/bin/python" -m yuma watch --once' in service
    assert f"StandardOutput=append:{tmp_path / 'watch.log'}" in service
    assert "OnUnitActiveSec=15min" in timer and "WantedBy=timers.target" in timer


@pytest.mark.skipif(not platforms.IS_LINUX, reason="Linux layout")
def test_claude_scratch_is_found_and_excluded_under_claude_uid(tmp_path, monkeypatch):
    from yuma import scratch

    base = tmp_path / "tmp"
    sess = base / f"claude-{os.getuid()}" / "-home-u-proj" / "af495e10-813c-4165-97af-e694617de639"
    f = _mk(sess / "scratchpad" / "x.bin")
    assert scratch.scratch_root([str(base)]) == str(base / f"claude-{os.getuid()}")
    monkeypatch.setenv("YUMA_T", str(base))
    clean_target(Target("t", ["$YUMA_T"], ""), 7, dry_run=False)
    assert f.exists()  # a live session's scratch is never part of the temp clean


# ---- reparented orphans (opt-in) ----------------------------------------------------------------

def test_reparented_groups_only_when_asked_and_marked():
    from yuma.procs import ProcInfo, find_orphans

    root = "/home/u/tmp" if os.name != "nt" else r"C:\t"
    arg = f"--user-data-dir={root}{os.sep}chrome-x"
    procs = [ProcInfo(1, 0, 0.0, "systemd", []), ProcInfo(900, 1, 10.0, "systemd", ["/lib/systemd/systemd", "--user"]),
             ProcInfo(1000, 900, 100.0, "chrome", ["chrome", arg])]
    assert find_orphans(procs, [root], now=5000.0) == []
    [o] = find_orphans(procs, [root], now=5000.0, reparented=True)
    assert o.reparented and [p.pid for p in o.procs] == [1000]


def test_watch_never_auto_kills_a_reparented_group(tmp_path, monkeypatch):
    from yuma import watch
    from yuma.procs import Orphan, ProcInfo

    killed = []
    monkeypatch.setattr(watch, "kill_group", lambda procs, *a, **k: killed.append(procs))
    monkeypatch.setattr(watch, "group_cpu", lambda procs, *a, **k: 0.0)
    o = Orphan("/t/chrome-x", "chrome-x", [ProcInfo(1000, 900, 1.0, "chrome", [])], 9999.0, reparented=True)
    monkeypatch.setattr(watch, "find_orphans", lambda *a, **k: [o])
    pol = Policy()
    monkeypatch.setattr(pol, "rule_for", lambda name: type("R", (), {"reap": "auto", "mode": "observe",
                                                                      "level": lambda self: 0})())
    with Store(tmp_path / "w.db") as st:
        watch.tick(pol, st, roots=[str(tmp_path)], dry_run=False, now=time.time(), procs_fn=lambda: [],
                   notify=None)
    assert killed == []


@pytest.mark.skipif(not platforms.IS_LINUX, reason="/proc/<pid>/maps")
def test_linux_memory_mapped_file_is_in_use(root):
    import mmap

    f = _mk(root / "model.bin", "w" * 4096)
    with open(f, "r+b") as fh:
        m = mmap.mmap(fh.fileno(), 0)
    # descriptor closed: only the mapping keeps the file in use now
    try:
        res = clean_target(_target(), 7, dry_run=False, workers=1)
        assert f.exists() and res.locked_top[0]["reason"].startswith("open by ")
    finally:
        m.close()


# ---- the in-use guard, end to end with a real process -----------------------------------------

@pytest.mark.parametrize("spelling", ["real", "link"])
def test_real_process_holding_an_entry_keeps_it(tmp_path, monkeypatch, spelling):
    """The macOS guard was dead for a release because tests fed it hand-made Windows paths.
    Here a real child process names the entry the way a browser does (--user-data-dir=...),
    and the whole chain (process table -> held_entries -> apply_policy) has to keep it."""
    import subprocess

    from yuma.actions import apply_policy
    from yuma.policy import Rule
    from yuma.procs import held_entries, list_procs

    root = tmp_path / "temp"
    entry = root / "webscout-live-1"
    f = _mk(entry / "old.bin", "x" * 10)
    spelled = root
    if spelling == "link":
        spelled = tmp_path / "temp-link"
        if not make_dir_link(spelled, root):
            pytest.skip("cannot create a directory link here")
        monkeypatch.setenv("TMPDIR", str(spelled))
        monkeypatch.setenv("TEMP", str(spelled))
    arg = f"--user-data-dir={spelled}{os.sep}webscout-live-1"
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", arg])
    try:
        deadline = time.time() + 10
        held = {}
        while time.time() < deadline:
            held = held_entries(list_procs(), [os.path.realpath(root)])
            if held:
                break
            time.sleep(0.1)
        assert held, "the child's argument was not matched to the entry"
        pol = Policy(rules=[Rule("webscout-*", age_days=1, mode="delete")])
        rep = apply_policy(pol, [os.path.realpath(root)], None, dry_run=False, held=held)
        assert f.exists() and rep.proposals[0].status == "held"
        assert str(child.pid) in rep.proposals[0].detail
    finally:
        child.kill()
        child.wait()
