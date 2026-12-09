"""Tests for the proactive side: families, snapshots, detection, policy actions, orphans, sandbox."""
import os
import subprocess
import sys
import time

import psutil
import pytest

from yuma.actions import apply_policy
from yuma.detect import detect
from yuma.digest import build_digest, render_text
from yuma.families import family_of
from yuma.forecast import clean_worth_it, forecast_disk
from yuma.policy import Policy, PolicyError, Rule, _parse, is_paused, pause, resume
from yuma.procs import ProcInfo, entry_in_arg, find_orphans, held_entries, kill_group, list_procs
from yuma.sandbox import MARKER, enforce_quota, run_sandboxed, sweep_stale
from yuma.snapshot import FamilyStat, Snapshot, take_snapshot
from yuma.store import Store
from yuma.watch import tick

DAY = 86400
MB = 1024**2


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))


def make_file(path, size=10, age_days=0.0):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    t = time.time() - age_days * DAY
    os.utime(path, (t, t))
    return path


def age_tree(path, age_days):
    t = time.time() - age_days * DAY
    for dirpath, _d, files in os.walk(path):
        for f in files:
            os.utime(os.path.join(dirpath, f), (t, t))
        os.utime(dirpath, (t, t))


# --- families -------------------------------------------------------------------------------

@pytest.mark.parametrize("name,expected", [
    ("webscout-crv-tab-profile-65036", "webscout-crv-tab-profile-#"),
    ("webscout-crv-tab-profile-50965", "webscout-crv-tab-profile-#"),
    ("wl-browser-zrZvbK", "wl-browser-<rnd>"),
    ("msedge_url_fetcher_1234_5678", "msedge_url_fetcher_#_#"),
    ("scoped_dir1234_5678", "scoped_dir#_#"),
    ("044B140A-76AA-45B6-A4B1-517C0A1B2C3D.tmp", "<guid>.tmp"),
    ("pyright-181816-4X6a6B7ZYa6R", "pyright-#-<rnd>"),
    ("visual-r1-qtvp4b9e", "visual-r#-<rnd>"),
    ("cv_debug.log", "cv_debug.log"),
])
def test_family_of(name, expected):
    assert family_of(name) == expected


def test_family_of_is_stable_for_its_own_output():
    assert family_of(family_of("webscout-crv-tab-profile-65036")) == "webscout-crv-tab-profile-#"


# --- snapshot + store -----------------------------------------------------------------------

def test_snapshot_groups_and_sizes(tmp_path):
    root = tmp_path / "t"
    for n in (1, 2, 3):
        make_file(root / f"webscout-crv-tab-profile-{n}0000" / "a.bin", 100)
    make_file(root / "loose.tmp", 50)
    snap = take_snapshot([str(root)], full=True)
    fam = snap.families["webscout-crv-tab-profile-#"]
    assert (fam.entries, fam.files, fam.bytes) == (3, 3, 300)
    assert snap.families["loose.tmp"].bytes == 50
    assert snap.total_bytes == 350


def test_quick_snapshot_counts_entries_without_walking(tmp_path):
    root = tmp_path / "t"
    make_file(root / "webscout-x-11111" / "a.bin", 100)
    snap = take_snapshot([str(root)], full=False)
    assert snap.families["webscout-x-#"].entries == 1
    assert snap.total_bytes == 0 and not snap.full


def test_snapshot_ignores_default_exclude(tmp_path):
    root = tmp_path / "t"
    make_file(root / "claude" / "session.db", 100)
    make_file(root / "other" / "a", 1)
    assert "claude" not in take_snapshot([str(root)], full=True).families


def test_store_roundtrip_and_cooldown(tmp_path):
    store = Store(tmp_path / "x.db")
    snap = Snapshot(ts=1000.0, full=True, free_bytes=5, disk_bytes=10,
                    families={"f": FamilyStat("f", 2, 3, 4, 1.0, 2.0, "f1")})
    store.add_snapshot(snap)
    got = store.snapshots()[0]
    assert got.families["f"].bytes == 4 and got.full and got.free_bytes == 5
    store.add_event("alert", "m", key="k", ts=1000.0)
    assert store.recently("alert", "k", 3600, now=1100.0)
    assert not store.recently("alert", "k", 3600, now=9000.0)
    store.add_event("alert", "dry", key="d", dry_run=True, ts=1000.0)
    assert not store.recently("alert", "d", 3600, now=1100.0)  # dry-run never starts a cooldown


# --- policy ---------------------------------------------------------------------------------

def test_policy_rule_matching_is_first_match_and_case_insensitive():
    pol = _parse({"rule": [{"match": "WebScout-*", "mode": "quarantine", "age_days": 1},
                           {"match": "*", "mode": "delete"}]})
    assert pol.rule_for("webscout-abc").mode == "quarantine"
    assert pol.rule_for("other").mode == "delete"


def test_policy_rejects_bad_values():
    with pytest.raises(PolicyError):
        _parse({"rule": [{"match": "a", "mode": "nuke"}]})
    with pytest.raises(PolicyError):
        _parse({"rule": [{"match": "a", "reap": "sometimes"}]})
    with pytest.raises(PolicyError):
        _parse({"general": {"nonsense": 1}})
    with pytest.raises(PolicyError):
        _parse({"rule": [{"mode": "observe"}]})


def test_kill_switch_file():
    assert not is_paused()
    pause("test")
    assert is_paused()
    assert resume() and not is_paused()


# --- detection ------------------------------------------------------------------------------

def snap_at(ts, fams, full=False, free=500 * 1024**3):
    s = Snapshot(ts=ts, full=full, free_bytes=free, disk_bytes=1000 * 1024**3)
    for name, (entries, size) in fams.items():
        s.families[name] = FamilyStat(name, entries, entries, size, 0, ts, name)
    return s


def test_no_baseline_no_new_family_flood():
    cur = snap_at(10_000, {"a": (50, 0)})
    assert not [a for a in detect([snap_at(9_000, {})], cur, Policy()) if a.kind == "new-family"]


def test_new_family_and_rate_alert():
    prev = [snap_at(1000 + i * 600, {"old": (5, 0)}) for i in range(6)]
    cur = snap_at(1000 + 6 * 600, {"old": (5, 0), "webscout-#": (40, 0)})
    kinds = {(a.kind, a.family) for a in detect(prev, cur, Policy())}
    assert ("new-family", "webscout-#") in kinds
    assert ("rate", "webscout-#") in kinds  # 40 entries in ~1h >= 30/h


def test_spike_against_baseline():
    prev = [snap_at(1000 + i * 600, {"f": (20, 0)}) for i in range(8)]
    cur = snap_at(1000 + 8 * 600, {"f": (80, 0)})
    assert any(a.kind == "spike" for a in detect(prev, cur, Policy(rate_entries_per_hour=10**9)))


def test_size_and_low_disk_alerts():
    cur = snap_at(0, {"f": (1, 6 * 1024**3)}, full=True, free=1024**3)
    kinds = {a.kind for a in detect([], cur, Policy())}
    assert {"temp-size", "low-disk"} <= kinds


def test_quick_snapshot_never_triggers_size_alert():
    cur = snap_at(0, {"f": (1, 0)}, full=False)
    assert "temp-size" not in {a.kind for a in detect([], cur, Policy())}


# --- forecast -------------------------------------------------------------------------------

def test_forecast_shrinking_free_space():
    gb = 1024**3
    snaps = [snap_at(i * 3600 * 6, {}, free=(100 - i) * gb) for i in range(5)]  # -4 GB/day
    f = forecast_disk(snaps)
    assert f.days_to_full == pytest.approx(96 / 4, rel=0.01)


def test_forecast_needs_history_and_stable_is_none():
    assert forecast_disk([snap_at(0, {})]) is None
    stable = [snap_at(i * 3600, {}, free=100 * 1024**3) for i in range(4)]
    assert forecast_disk(stable).days_to_full is None


def test_clean_worth_it():
    assert not clean_worth_it(100 * MB, 200) and clean_worth_it(300 * MB, 200)


# --- orphan processes -----------------------------------------------------------------------

ROOT = r"C:\Users\u\AppData\Local\Temp" if sys.platform == "win32" else "/home/u/tmp"
SEP = os.sep


def proc(pid, ppid, t, arg=None):
    return ProcInfo(pid, ppid, t, "msedge.exe", ["msedge.exe"] + ([arg] if arg else []))


@pytest.mark.skipif(sys.platform != "win32", reason="Windows paths, compared case-insensitively")
def test_entry_in_arg_windows():
    arg = rf"--user-data-dir={ROOT}\webscout-crv-tab-profile-1"
    assert entry_in_arg(arg, [ROOT]) == (ROOT + r"\webscout-crv-tab-profile-1").lower()
    assert entry_in_arg(rf"--user-data-dir={ROOT}\webscout-x\sub\dir", [ROOT]).endswith(r"\webscout-x")
    assert entry_in_arg(r"C:\elsewhere\webscout-x", [ROOT]) is None
    assert entry_in_arg(ROOT, [ROOT]) is None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths")
def test_entry_in_arg_posix_keeps_forward_slashes_and_finds_aliases(tmp_path, monkeypatch):
    from yuma.procs import held_key

    root = tmp_path / "t"
    root.mkdir()
    link = tmp_path / "alias"
    link.symlink_to(root, target_is_directory=True)
    monkeypatch.setenv("TMPDIR", str(link))  # children inherit this spelling; yuma lists the resolved one
    key = held_key(str(root / "chrome-1"))
    # the bug this guards: keys used to be built with backslashes, so nothing on macOS/Linux ever matched
    assert "\\" not in key
    assert entry_in_arg(f"--user-data-dir={root}/chrome-1/Default", [str(root)]) == key
    # a process that spells the temp folder through a link still holds the real entry
    assert entry_in_arg(f"--user-data-dir={link}/chrome-1", [str(root)]) == key
    assert entry_in_arg(f"{tmp_path}/elsewhere/chrome-1", [str(root)]) is None


def test_orphan_group_found_with_children_and_dead_parent():
    arg = f"--user-data-dir={ROOT}{SEP}webscout-p-1"
    procs = [proc(10, 999, 100.0, arg),  # parent 999 does not exist
             proc(11, 10, 101.0, arg), proc(12, 10, 102.0)]  # child without the path still in group
    [o] = find_orphans(procs, [ROOT], now=5000.0)
    assert {p.pid for p in o.procs} == {10, 11, 12}


def test_not_orphan_when_parent_alive_or_pid_reused_or_young():
    arg = f"--user-data-dir={ROOT}{SEP}webscout-p-1"
    alive = [proc(1, 0, 10.0), proc(10, 1, 100.0, arg)]
    assert find_orphans(alive, [ROOT], now=5000.0) == []
    # pid 1 started AFTER its supposed child: it is a reused pid, the real parent is dead
    reused = [proc(1, 0, 900.0), proc(10, 1, 100.0, arg)]
    assert len(find_orphans(reused, [ROOT], now=5000.0)) == 1
    young = [proc(10, 999, 4990.0, arg)]
    assert find_orphans(young, [ROOT], now=5000.0, grace_s=1800) == []


@pytest.mark.skipif(sys.platform != "win32", reason="macOS re-parents orphans to launchd, like apps started from the Dock: they cannot be told apart")
def test_real_orphan_found_and_killed(tmp_path):
    root = tmp_path / "t"
    entry = root / "webscout-real-1"
    entry.mkdir(parents=True)
    child_code = "import time; time.sleep(120)"
    parent_code = (f"import subprocess,sys; subprocess.Popen([sys.executable,'-c',{child_code!r},"
                   f"r'--user-data-dir={entry}'])")
    subprocess.run([sys.executable, "-c", parent_code], check=True)  # parent exits at once
    time.sleep(1.0)
    try:
        [o] = find_orphans(list_procs(), [str(root)], now=time.time() + 10)
        assert o.name == "webscout-real-1"
        assert kill_group(o.procs) >= 1
        time.sleep(0.5)
        assert find_orphans(list_procs(), [str(root)], now=time.time() + 10) == []
    finally:
        for p in list_procs():
            if any(str(entry) in a for a in p.cmdline):
                psutil.Process(p.pid).kill()


# --- policy actions -------------------------------------------------------------------------

def policy(**kw):
    rules = kw.pop("rules", [Rule("webscout-*", age_days=1, mode="quarantine")])
    return Policy(rules=rules, **kw)


def test_quarantines_only_old_files_of_matching_family(tmp_path):
    root = tmp_path / "t"
    make_file(root / "webscout-a-1" / "old.bin", 100, age_days=3)
    make_file(root / "webscout-a-1" / "new.bin", 100, age_days=0)
    make_file(root / "keep" / "old.bin", 100, age_days=30)  # no rule: untouched
    rep = apply_policy(policy(), [str(root)], None, dry_run=False, quarantine_base=tmp_path / "q")
    assert rep.bytes_freed == 100 and rep.files == 1
    assert not (root / "webscout-a-1" / "old.bin").exists()
    assert (root / "webscout-a-1" / "new.bin").exists()
    assert (root / "keep" / "old.bin").exists()
    from yuma.quarantine import restore
    assert restore(rep.quarantine_run, tmp_path / "q")[0] == 1
    assert (root / "webscout-a-1" / "old.bin").exists()


def test_fully_old_entry_dir_is_removed(tmp_path):
    root = tmp_path / "t"
    make_file(root / "webscout-a-1" / "sub" / "old.bin", 100, age_days=3)
    age_tree(root / "webscout-a-1", 3)
    apply_policy(policy(), [str(root)], None, dry_run=False, quarantine_base=tmp_path / "q")
    assert not (root / "webscout-a-1").exists()


def test_dry_run_and_suggest_and_observe_change_nothing(tmp_path):
    root = tmp_path / "t"
    f = make_file(root / "webscout-a-1" / "old.bin", 100, age_days=3)
    dry = apply_policy(policy(), [str(root)], None, dry_run=True)
    assert f.exists() and dry.proposals[0].status == "proposed"
    for mode in ("suggest", "observe"):
        rep = apply_policy(policy(rules=[Rule("webscout-*", 1, mode)]), [str(root)], None, dry_run=False)
        assert f.exists() and rep.bytes_freed == 0
    rep = apply_policy(policy(), [str(root)], None, dry_run=False, only_suggest=True)
    assert f.exists() and rep.bytes_freed == 0  # not idle: degraded to suggestion


def test_held_entry_is_never_touched(tmp_path):
    root = tmp_path / "t"
    f = make_file(root / "webscout-live-1" / "old.bin", 100, age_days=3)
    held = {os.path.normcase(str(root / "webscout-live-1")): [ProcInfo(1, 0, 0.0, "msedge.exe", [])]}
    rep = apply_policy(policy(), [str(root)], None, dry_run=False, held=held)
    assert f.exists() and rep.proposals[0].status == "held"


def test_per_run_cap_stops_the_run(tmp_path):
    root = tmp_path / "t"
    for i in range(3):
        make_file(root / f"webscout-{i}-x" / "old.bin", 600 * 1024, age_days=3)
    pol = policy(max_gb_per_run=1.2 * MB / 1024**3)  # room for two 600 KB entries
    rep = apply_policy(pol, [str(root)], None, dry_run=False, quarantine_base=tmp_path / "q")
    assert sorted(p.status for p in rep.proposals) == ["capped", "done", "done"]


def test_emergency_age_override(tmp_path):
    root = tmp_path / "t"
    f = make_file(root / "webscout-a-1" / "half.bin", 100, age_days=0.5)
    pol = policy(rules=[Rule("webscout-*", age_days=7, mode="quarantine")])
    apply_policy(pol, [str(root)], None, dry_run=False, quarantine_base=tmp_path / "q")
    assert f.exists()
    apply_policy(pol, [str(root)], None, dry_run=False, quarantine_base=tmp_path / "q", age_override_days=0.25)
    assert not f.exists()


def test_events_are_recorded(tmp_path):
    root = tmp_path / "t"
    make_file(root / "webscout-a-1" / "old.bin", 100, age_days=3)
    store = Store(tmp_path / "x.db")
    apply_policy(policy(), [str(root)], store, dry_run=True)
    [e] = store.events()
    assert e["dry_run"] and e["kind"] == "proposal"


# --- the tick: gating -----------------------------------------------------------------------

def tick_env(tmp_path):
    root = tmp_path / "t"
    make_file(root / "webscout-a-1" / "old.bin", 1024 * 1024, age_days=3)
    return root, Store(tmp_path / "x.db")


def run_tick(root, store, pol, **kw):
    kw.setdefault("procs_fn", lambda: [])
    kw.setdefault("idle_fn", lambda: 0.0)
    kw.setdefault("quarantine_base", root.parent / "q")
    return tick(pol, store, roots=[str(root)], **kw)


def test_tick_does_nothing_destructive_while_user_is_active(tmp_path):
    root, store = tick_env(tmp_path)
    rep = run_tick(root, store, policy(min_gain_mb=0), idle_fn=lambda: 0.0)
    assert rep.trigger == "none" and (root / "webscout-a-1" / "old.bin").exists()


def test_tick_acts_when_idle_and_respects_kill_switch(tmp_path):
    root, store = tick_env(tmp_path)
    f = root / "webscout-a-1" / "old.bin"
    pause("test")
    rep = run_tick(root, store, policy(min_gain_mb=0), idle_fn=lambda: 10_000)
    assert f.exists() and any("paused" in s for s in rep.skipped)
    resume()
    rep = run_tick(root, store, policy(min_gain_mb=0), idle_fn=lambda: 10_000)
    assert rep.trigger == "idle" and not f.exists()


def test_tick_skips_clean_that_is_not_worth_it(tmp_path):
    root, store = tick_env(tmp_path)
    rep = run_tick(root, store, policy(min_gain_mb=500), idle_fn=lambda: 10_000)
    assert (root / "webscout-a-1" / "old.bin").exists() and any("not worth" in s for s in rep.skipped)


def test_tick_dry_run_logs_but_changes_nothing(tmp_path):
    root, store = tick_env(tmp_path)
    rep = run_tick(root, store, policy(min_gain_mb=0), idle_fn=lambda: 10_000, dry_run=True)
    assert (root / "webscout-a-1" / "old.bin").exists()
    assert any(e["dry_run"] for e in store.events())


def test_tick_alert_cooldown(tmp_path):
    root, store = tick_env(tmp_path)
    sent = []
    pol = policy(temp_gb=0.0000001)  # any full snapshot is "too big"
    run_tick(root, store, pol, notify=lambda t, b: sent.append(t))
    run_tick(root, store, pol, notify=lambda t, b: sent.append(t))
    assert sent.count("yuma: temp-size") == 1


# --- sandbox --------------------------------------------------------------------------------

def test_enforce_quota_evicts_oldest_first(tmp_path):
    d = tmp_path / "s"
    make_file(d / "a", 100, age_days=3)
    make_file(d / "b", 100, age_days=2)
    make_file(d / "c", 100, age_days=1)
    (d / MARKER).write_text("{}")
    assert enforce_quota(d, 200) == 100
    assert not (d / "a").exists() and (d / "b").exists() and (d / MARKER).exists()


def test_run_sandboxed_redirects_temp_and_cleans_up(tmp_path):
    base = tmp_path / "sb"
    seen = tmp_path / "seen.txt"
    code = ("import os,tempfile;"
            "p=os.path.join(tempfile.gettempdir(),'leak.bin');open(p,'wb').write(b'x'*1000);"
            f"open(r'{seen}','w').write(tempfile.gettempdir())")
    assert run_sandboxed([sys.executable, "-c", code], "t", 10**6, base=base, poll_s=0.2) == 0
    assert str(base) in seen.read_text()
    assert list(base.iterdir()) == []  # the private folder, and the leak in it, are gone


def test_sweep_stale_only_removes_dead_owner_and_ours(tmp_path):
    base = tmp_path / "sb"
    dead, live, foreign = base / "dead", base / "live", base / "foreign"
    for d in (dead, live, foreign):
        d.mkdir(parents=True)
    me = psutil.Process()
    (dead / MARKER).write_text('{"pid": 999999, "create_time": 1.0}')
    (live / MARKER).write_text(f'{{"pid": {me.pid}, "create_time": {me.create_time()}}}')
    assert sweep_stale(base) == ["dead"]
    assert live.exists() and foreign.exists()  # no marker = not ours = untouched


# --- digest ---------------------------------------------------------------------------------

def test_digest_reports_fixed_and_regressed(tmp_path):
    store = Store(tmp_path / "x.db")
    now = 100 * DAY
    n = 10
    for i in range(n):
        ts = now - 7 * DAY + i * (7 * DAY / n)
        a = 30 * (i + 1) if i < 5 else 150   # leaks in the first half, flat in the second: fixed
        b = 0 if i < 5 else 30 * (i - 4)    # quiet, then leaks: regressed
        store.add_snapshot(snap_at(ts, {"fixedfam": (a, 0), "regfam": (b, 0)}, full=True))
    store.add_event("action", "q", data={"bytes": 5 * MB, "status": "done"}, ts=now - DAY)
    store.add_event("action", "dry", data={"bytes": 99 * MB}, dry_run=True, ts=now - DAY)
    d = build_digest(store, 7, now=now)
    trend = {o.family: o.trend for o in d.offenders}
    assert trend["fixedfam"] == "fixed" and trend["regfam"] == "regressed"
    assert d.freed_bytes == 5 * MB  # dry-run decisions do not count as freed
    assert "fixedfam" in render_text(d)
