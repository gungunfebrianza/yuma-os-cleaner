"""Tests for the performance work and the new commands: the libproc in-use index (macOS), the
getattrlistbulk walk (macOS), the folder-size cache, saved rescue plans, rescue -i, the receipt,
free-space trend, home screen, space/trash, downloads, projects, budgets, diff, dupes, Claude Code
hooks and status line, dev-tool caches, notification restore links, adaptive watch ticks, the
lazy console, shell completion and the dashboard ETag. All in sandboxed temp folders."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yuma import (budgets, claudehooks, complete, devcache, diskcli, downloads, dupes, foldercache, home, macspace,
                  notify, out, plans, projects, receipt, scratch, statusline, trend, watch)
from yuma.cli import app, eta_text
from yuma.live import folder_stats
from yuma.policy import Policy
from yuma.store import Store

OLD = time.time() - 30 * 86400
HOURS_AGO_10 = time.time() - 10 * 3600
MAC = sys.platform == "darwin"
GB = 1024**3


def _mk(path: Path, content: str = "x", mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.utime(path, (mtime, mtime))
    return path


def _age_tree(root: Path, mtime: float = OLD) -> None:
    for dirpath, _dirs, _files in os.walk(root, topdown=False):
        os.utime(dirpath, (mtime, mtime))


def _json_run(monkeypatch, args: list[str]) -> dict:
    """Invoke in --json mode (what out.setup() does for the real command line) and parse the object."""
    monkeypatch.setattr(out, "_base", "json")
    r = CliRunner().invoke(app, args)
    monkeypatch.setattr(out, "_base", "human")
    out.set_mode("human")
    assert r.exit_code == 0, r.output
    return json.loads(r.output.strip().splitlines()[-1])


@pytest.fixture
def env(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    (temp / "claude").mkdir(parents=True)
    for var in ("TEMP", "TMP", "TMPDIR"):
        monkeypatch.setenv(var, str(temp))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    for mod in (diskcli, scratch):
        monkeypatch.setattr(mod, "temp_roots", lambda: [str(temp)])
    monkeypatch.setattr(diskcli.devcache, "survey", lambda caches, *_a, **_k: [])  # never a real package manager
    return temp


# --- libproc (macOS) ------------------------------------------------------------------------------

@pytest.mark.skipif(not MAC, reason="libproc is macOS")
def test_libproc_sees_open_mapped_and_cwd(tmp_path):
    from yuma import libproc

    held, mapped = tmp_path / "held.bin", tmp_path / "mapped.bin"
    held.write_bytes(b"h" * 4096)
    mapped.write_bytes(b"m" * 8192)
    code = (f"import mmap,os,time\nf=open({str(held)!r},'rb')\ng=open({str(mapped)!r},'rb')\n"
            f"mm=mmap.mmap(g.fileno(),0,access=mmap.ACCESS_READ)\ng.close()\nos.chdir({str(tmp_path)!r})\n"
            "print('ok',flush=True)\ntime.sleep(30)")
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "ok"
        idx = libproc.scan(prefixes=(str(tmp_path), os.path.realpath(tmp_path)))
        for f in (held, mapped, tmp_path):
            st = os.stat(f)
            assert p.pid in {pid for pid, _n in idx.get((st.st_dev, st.st_ino), set())}, f
    finally:
        p.kill()
        p.wait()


@pytest.mark.skipif(not MAC, reason="libproc is macOS")
def test_clean_keeps_a_file_another_process_has_open_on_macos(tmp_path):
    from yuma.cleaner import clean_target
    from yuma.targets import Target

    root = tmp_path / "t"
    held = _mk(root / "held.log", "x" * 100)
    free = _mk(root / "free.log", "y" * 100)
    p = subprocess.Popen([sys.executable, "-c", f"f=open({str(held)!r});print('ok',flush=True);import time;"
                                                f"time.sleep(30)"], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "ok"
        r = clean_target(Target("t", [str(root)], "", literal=True), 1, dry_run=False)
    finally:
        p.kill()
        p.wait()
    assert held.exists() and not free.exists()
    assert r.skipped_locked == 1 and "open by" in r.locked_top[0]["reason"]


def test_failed_scan_marks_every_file_in_use():
    from yuma.cleaner import _in_use_reason
    from yuma.owners import FAILED_SCAN

    st = os.stat(__file__)
    assert _in_use_reason({FAILED_SCAN: {(0, "x")}}, st) == "could not check whether a process has it open"
    assert _in_use_reason({}, st) is None


# --- getattrlistbulk walk (macOS) -----------------------------------------------------------------

@pytest.mark.skipif(not MAC, reason="getattrlistbulk is macOS")
def test_bulk_listing_equals_lstat(tmp_path):
    from yuma import macwalk

    for i in range(300):
        _mk(tmp_path / f"f{i}.bin", "x" * i, mtime=OLD + i)
    (tmp_path / "sub dir").mkdir()
    os.symlink("/etc", tmp_path / "link")
    os.link(tmp_path / "f1.bin", tmp_path / "hard.bin")
    (tmp_path / "f2.bin").chmod(0o444)
    (tmp_path / "ünïcode é.txt").write_text("u")
    rows = macwalk.listdir_stat(str(tmp_path))
    assert {r[0] for r in rows} == set(os.listdir(tmp_path))
    for name, full, b in rows:
        s = os.lstat(full)
        fields = ["st_mode", "st_dev", "st_ino", "st_uid", "st_mtime_ns", "st_ctime_ns", "st_size", "st_mtime", "st_ctime"]
        if not os.path.isdir(full) or os.path.islink(full):
            fields.append("st_nlink")
        for f in fields:
            assert getattr(b, f) == getattr(s, f), (name, f)


@pytest.mark.skipif(not MAC, reason="getattrlistbulk is macOS")
def test_bulk_and_scandir_walks_agree(tmp_path, monkeypatch):
    from yuma import cleaner

    for d in range(5):
        for f in range(20):
            _mk(tmp_path / f"d{d}" / f"s{f % 3}" / f"f{f}.txt", "z" * f)
    bulk = folder_stats(str(tmp_path), depth=1)
    monkeypatch.setattr(cleaner, "_BULK", False)
    plain = folder_stats(str(tmp_path), depth=1)
    assert (bulk.bytes, bulk.files, bulk.newest, sorted(bulk.newest_files)) == \
        (plain.bytes, plain.files, plain.newest, sorted(plain.newest_files))


# --- folder cache ---------------------------------------------------------------------------------

def test_folder_cache_answers_unchanged_idle_folders_only(tmp_path):
    from yuma import stale

    root = tmp_path / "temp"
    idle = root / "idle-run"
    _mk(idle / "a" / "x.bin", "x" * 1000)
    _mk(idle / "b.bin", "y" * 10)
    _age_tree(idle)
    busy = root / "busy"
    _mk(busy / "now.bin", "n" * 5, mtime=time.time())
    cache_file = tmp_path / "fc.json.gz"
    c1 = foldercache.FolderCache(cache_file)
    first = {f.name: f.bytes for f in stale.find_folders([str(root)], cache=c1)}
    c1.save()
    c2 = foldercache.FolderCache(cache_file)
    again = {f.name: f.bytes for f in stale.find_folders([str(root)], cache=c2)}
    assert again == first and c2.hits == 1 and c2.misses == 1  # busy folders are never remembered
    c2.save()
    _mk(idle / "a" / "new.bin", "z" * 7)  # a new entry changes the sub-folder's mtime and ctime...
    if sys.platform != "win32":
        _age_tree(idle)  # ...and setting the mtime back does not fool it: ctime cannot be set back
    # (Windows has no change time, st_ctime is the creation time: there a backdated mtime would pass)
    c3 = foldercache.FolderCache(cache_file)
    third = {f.name: f.bytes for f in stale.find_folders([str(root)], cache=c3)}
    assert c3.hits == 0 and third["idle-run"] == first["idle-run"] + 7


def test_folder_cache_expires(tmp_path):
    root = tmp_path / "d"
    _mk(root / "f.bin", "x" * 10)
    _age_tree(root)
    seen: list = []
    fs = folder_stats(str(root), depth=1, keep_newest=4, track_parts=False, dirs_out=seen)
    c = foldercache.FolderCache(tmp_path / "c.gz", now=time.time())
    c.store(str(root), fs, seen)
    c.save()
    later = foldercache.FolderCache(tmp_path / "c.gz", now=time.time() + foldercache.TTL_S + 60)
    assert later.lookup(str(root)) is None


# --- saved rescue plans ---------------------------------------------------------------------------

def test_rescue_plan_is_saved_and_executed_exactly(env, monkeypatch):
    r42 = env / "r42full"
    _mk(r42 / "x.bin", "x" * 5000, mtime=HOURS_AGO_10)
    _age_tree(r42, HOURS_AGO_10)
    pid = _json_run(monkeypatch, ["rescue", "--skip", "caches"])["plan_id"]
    late = env / "r43late"  # appears after the plan: a saved plan does not take it
    _mk(late / "y.bin", "y" * 100, mtime=HOURS_AGO_10)
    _age_tree(late, HOURS_AGO_10)
    res = CliRunner().invoke(app, ["rescue", "--execute", "--plan", "last", "--yes"])
    assert res.exit_code == 0, res.output
    assert not r42.exists() and late.exists()
    assert "receipt" in res.output
    with pytest.raises(plans.PlanError):
        plans.load(pid)  # executed once, then gone


def test_saved_plan_refuses_when_too_old(env):
    p = plans.save(params={"idle_hours": 6, "min_age_days": 1}, steps=[("stale", "x", 1)], stale=[], temp_plan=None,
                   temp_ex=[], sessions=[], builds=[], caches=[], left=[], now=time.time() - plans.PLAN_TTL_S - 5)
    with pytest.raises(plans.PlanError, match="min old"):
        plans.load(p)
    with pytest.raises(plans.PlanError):
        plans.load("../../etc/passwd")


def test_rescue_plan_needs_execute_and_rejects_bad_skip(env):
    r = CliRunner().invoke(app, ["rescue", "--plan", "last"])
    assert r.exit_code != 0 and "--execute" in r.output
    r = CliRunner().invoke(app, ["rescue", "--skip", "cachez"])
    assert r.exit_code != 0 and "unknown step" in r.output


def test_parse_pick():
    assert out.parse_pick("", 4) == [1, 2, 3, 4]
    assert out.parse_pick("0", 4) == []
    assert out.parse_pick("1,3", 4) == [1, 3]
    assert out.parse_pick("2-4 1", 4) == [1, 2, 3, 4]
    with pytest.raises(ValueError):
        out.parse_pick("5", 4)
    with pytest.raises(ValueError):
        out.parse_pick("x", 4)


# --- receipt, trend, ETA --------------------------------------------------------------------------

def test_receipt_lines_and_bar():
    assert receipt.free_bar(25, 100, width=4) == "[###-] 25% free"
    ls = receipt.lines(volume=None, free_before=None, free_after=None, parts={"temp": 2 * GB, "stale": 0},
                       quarantined=True, stayed=["3 in use"], undo="yuma restore R", keep_days=14,
                       lifetime=(10 * GB, time.time() - 86400))
    text = "\n".join(ls)
    assert "moved" in text and "temp 2.0 GB" in text and "stale" not in text
    assert "undo    yuma restore R" in text and "so far  yuma has freed 10.0 GB" in text


def test_trend_records_sparse_points_and_forecasts(tmp_path):
    with Store(tmp_path / "t.db") as st:
        now = time.time()
        for i in range(10):
            assert trend.record(st, "/", (100 - i) * GB, 500 * GB, now=now - (10 - i) * 3600)
        assert not trend.record(st, "/", 90 * GB, 500 * GB, now=now - 3600 + 60)  # too soon after the last
        pts = trend.history(st, "/", now=now)
    line, fc = trend.summary(pts, ascii_only=True)
    assert fc is not None and fc.bytes_per_day < 0 and "/day" in line and "full in" in line
    assert trend.spark([1, 2, 3, 4], ascii_only=True)[0] == "_"


def test_eta_text():
    assert eta_text(100, 1.0, {"scanned": 1100}) == " · ~10s left"
    assert "past last run" in eta_text(2000, 1.0, {"scanned": 1000})
    assert eta_text(10, 1.0, None) == ""


# --- home, space, statusline ----------------------------------------------------------------------

def test_home_uses_last_status_and_bare_yuma_runs_it(env):
    with Store() as st:
        st.meta_set("last_status", json.dumps({"ts": time.time(), "rescue_bytes": 5 * GB,
                                               "parts": {"caches": 4 * GB, "stale": GB}}))
    data = home.gather()
    assert data["actions"][0]["command"] == "yuma rescue" and data["actions"][0]["gain"] == 5 * GB
    r = CliRunner().invoke(app, [])
    assert r.exit_code == 0 and "Next" in r.output and "yuma rescue" in r.output


def test_statusline_is_fast_and_reads_history(env):
    with Store() as st:
        import shutil

        du = shutil.disk_usage(str(env))
        st.meta_set(f"free_history:{os.path.realpath('/')}", "[]")
        st.meta_set("last_status", json.dumps({"ts": time.time(), "rescue_bytes": 3 * GB}))
        _ = du
    line = statusline.line()
    assert line.startswith("disk ") and "3.0 GB reclaimable" in line


def test_space_and_trash_run(env, monkeypatch):
    assert "trash" in _json_run(monkeypatch, ["space"])
    assert _json_run(monkeypatch, ["trash"])["ok"]


def test_parse_local_snapshots():
    text = ("Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-20-101530.local\n"
            "com.apple.os.update-ABC\n")
    snaps = macspace.parse_snapshots(text)
    assert [s.name for s in snaps] == ["com.apple.TimeMachine.2026-12-20-101530.local", "com.apple.os.update-ABC"]
    assert snaps[0].created is not None and snaps[1].created is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="freedesktop Trash is Linux")
def test_linux_trash_empties_through_the_cleaner(env, tmp_path, monkeypatch):
    from yuma import trash

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    files, info = trash.linux_trash_dirs()
    _mk(Path(files) / "old.txt", "x" * 50)
    _mk(Path(info) / "old.txt.trashinfo", "[Trash Info]")
    assert trash.info().bytes == 50
    ok, _detail, freed = trash.empty()
    assert ok and freed >= 50 and not os.listdir(files)


# --- downloads ------------------------------------------------------------------------------------

def test_download_product_matching():
    apps = {downloads.norm("Slack.app"): "Slack.app", downloads.norm("Google Chrome.app"): "Google Chrome.app",
            downloads.norm("Go.app"): "Go.app"}
    assert downloads.match_installed("Slack-4.41.105-macOS.dmg", apps) == "Slack.app"
    assert downloads.match_installed("googlechrome.dmg", apps) == "Google Chrome.app"
    assert downloads.match_installed("go1.23.darwin-arm64.pkg", apps) == ""  # 'go' is too short to trust
    assert downloads.kind_of("a.tar.gz") == "archive" and downloads.kind_of("x.MSI") == "installer"
    assert downloads.kind_of("notes.txt") is None


def test_downloads_lists_old_installers_and_quarantines(env, tmp_path, monkeypatch):
    dl = tmp_path / "Downloads"
    old = _mk(dl / "Slack-4.41.dmg", "s" * 300)
    _mk(dl / "fresh.pkg", "f", mtime=time.time())
    _mk(dl / "report.zip", "z" * 10)  # archives only with --kind archive
    _mk(dl / "notes.txt", "n")
    found = downloads.scan(str(dl), min_age_days=30, apps={"slack": "Slack.app"})
    assert [d.name for d in found] == ["Slack-4.41.dmg"] and found[0].installed == "Slack.app"
    monkeypatch.setattr(downloads, "installed_apps", lambda: {"slack": "Slack.app"})
    data = _json_run(monkeypatch, ["downloads", "--folder", str(dl), "--execute", "--yes"])
    assert not old.exists() and data["quarantine_run"]
    assert (dl / "report.zip").exists() and (dl / "fresh.pkg").exists()


# --- projects -------------------------------------------------------------------------------------

def test_projects_ranks_idle_dependency_folders(env, tmp_path):
    code = tmp_path / "code"
    idle = code / "old-app"
    _mk(idle / "node_modules" / "left-pad" / "index.js", "x" * 2000)
    _mk(idle / "package.json", "{}")
    _age_tree(idle)
    os.utime(idle / "package.json", (OLD, OLD))
    venv_p = code / "pyproj"
    _mk(venv_p / ".venv" / "pyvenv.cfg", "home = /usr")
    _mk(venv_p / ".venv" / "lib" / "big.so", "y" * 3000)
    _mk(venv_p / "main.py", "print()", mtime=time.time())  # touched today
    found = projects.find([str(code)])
    kinds = {Path(d.path).name: d for d in found}
    assert set(kinds) == {"node_modules", ".venv"}
    ok, kept = projects.split(found, 30, [])
    assert [Path(d.path).name for d in ok] == ["node_modules"] and [Path(d.path).name for d in kept] == [".venv"]
    r = CliRunner().invoke(app, ["projects", "--path", str(code), "--min-mb", "0", "--idle-days", "30",
                                 "--execute", "--yes", "--quarantine"])
    assert r.exit_code == 0, r.output
    assert not (idle / "node_modules").exists() and (venv_p / ".venv").exists()


# --- budgets --------------------------------------------------------------------------------------

def test_budgets_alert_and_name_what_grew(env, tmp_path):
    assert budgets.parse_bytes("5G") == 5 * GB and budgets.parse_bytes("1.5k") == 1536
    with pytest.raises(ValueError):
        budgets.parse_bytes("lots")
    d = tmp_path / "cache"
    _mk(d / "a" / "x.bin", "x" * 100)
    budgets.add(str(d), 150)
    first = budgets.check()
    assert first and not first[0].over
    _mk(d / "b" / "y.bin", "y" * 200)
    second = budgets.check()
    assert second[0].over and second[0].grew[0][0] == "b"
    assert "over its" in second[0].message() and "b +200.0 B" in second[0].message()


def test_watch_budget_and_purge_warning_steps(env, tmp_path):
    from yuma.quarantine import Quarantine

    pol = Policy()
    d = tmp_path / "cache"
    _mk(d / "x.bin", "x" * 500)
    budgets.add(str(d), 100)
    q = Quarantine(base=tmp_path / "q")
    victim = _mk(tmp_path / "v" / "big.bin", "v" * (11 * 1024**2))
    with q:
        q.stash("t", str(victim), victim.stat().st_size)
    old = time.time() - (pol.keep_days - 0.5) * 86400  # purged in about 12 h
    os.utime(q.run_dir, (old, old))
    said = []
    with Store(tmp_path / "w.db") as st:
        rep = watch.TickReport(snapshot=None)
        for _ in range(2):  # the second tick stays quiet: each warning is said once
            watch._budget_step(pol, st, rep, [], None, dry_run=False, now=time.time(),
                               say=lambda t, b: said.append(t))
            watch._purge_warn_step(pol, st, rep, [], None, dry_run=False, now=time.time(),
                                   say=lambda t, b: said.append(t), quarantine_base=tmp_path / "q")
    assert said == ["yuma: over budget", "yuma: quarantine purge soon"]


# --- adaptive watch, battery saver ----------------------------------------------------------------

def test_adaptive_ticks_space_out_when_quiet(env, tmp_path):
    pol = Policy(interval_minutes=10)
    with Store(tmp_path / "a.db") as st:
        rep = watch.TickReport(snapshot=None)
        now = time.time()
        assert watch.plan_next_tick(pol, st, rep, now) == 1200  # quiet: twice the interval
        assert watch.plan_next_tick(pol, st, rep, now) == 2400
        assert watch.plan_next_tick(pol, st, rep, now) == 2400  # capped at adaptive_max_factor (4)
        ok, _why = watch.adaptive_due(pol, st, now + 600, [str(env)])
        assert not ok
        rep.alerts.append(object())
        assert watch.plan_next_tick(pol, st, rep, now) == 600  # something happened: back to the interval
        pol.adaptive_ticks = False
        assert watch.adaptive_due(pol, st, now, [str(env)])[0]


def test_light_tick_defers_the_full_snapshot(env, tmp_path):
    pol = Policy()
    with Store(tmp_path / "l.db") as st:
        first = watch.tick(pol, st, roots=[str(env)], idle_fn=lambda: 0, procs_fn=lambda: [])
        assert first.snapshot.full  # no full snapshot yet: the first one is never deferred
        later = watch.tick(pol, st, roots=[str(env)], now=time.time() + pol.full_every_minutes * 60 + 5,
                           idle_fn=lambda: 0, procs_fn=lambda: [], light="on battery (40%)")
    assert not later.snapshot.full and any("on battery" in s for s in later.skipped)


# --- diff, dupes ----------------------------------------------------------------------------------

def test_diff_names_new_and_grown_families(env, monkeypatch):
    from yuma.snapshot import FamilyStat, Snapshot

    now = time.time()
    with Store() as st:
        st.add_snapshot(Snapshot(ts=now - 86400, full=True, free_bytes=50 * GB, disk_bytes=100 * GB,
                                 families={"a": FamilyStat("a", 1, 1, 100), "gone": FamilyStat("gone", 1, 1, 50)}))
        st.add_snapshot(Snapshot(ts=now, full=True, free_bytes=49 * GB, disk_bytes=100 * GB,
                                 families={"a": FamilyStat("a", 1, 1, 900), "new": FamilyStat("new", 1, 1, 300)}))
    data = _json_run(monkeypatch, ["diff", "--since", "24h"])
    assert data["new"] == [["new", 300]] and data["grew"] == [["a", 800]] and ["gone", 50] in data["shrank"]


def test_dupes_finds_copies_but_not_hard_links(tmp_path):
    blob = os.urandom(200_000)
    (tmp_path / "a.bin").write_bytes(blob)
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "copy.bin").write_bytes(blob)
    os.link(tmp_path / "a.bin", tmp_path / "hard.bin")
    (tmp_path / "other.bin").write_bytes(blob[:-1] + b"!")  # same size, different end
    groups = dupes.find([str(tmp_path)], min_bytes=1000)
    assert len(groups) == 1 and len(groups[0].paths) == 2 and groups[0].wasted == 200_000


# --- Claude Code hooks ----------------------------------------------------------------------------

def test_claude_hook_install_keeps_other_settings_and_uninstalls_cleanly(env, tmp_path):
    path = claudehooks.settings_path()
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"model": "x", "hooks": {"SessionEnd": [{"hooks": [{"type": "command",
                                                                                     "command": "other"}]}]},
                                "statusLine": {"type": "command", "command": "mine"}}))
    changed = claudehooks.install(statusline=True)
    data = json.loads(path.read_text())
    assert data["model"] == "x" and len(data["hooks"]["SessionEnd"]) == 2
    assert data["statusLine"]["command"] == "mine" and any("left as it is" in c for c in changed)
    claudehooks.install()  # twice: still one yuma entry
    assert len(json.loads(path.read_text())["hooks"]["SessionEnd"]) == 2
    claudehooks.uninstall()
    data = json.loads(path.read_text())
    assert data["hooks"]["SessionEnd"] == [{"hooks": [{"type": "command", "command": "other"}]}]
    assert (path.parent / "settings.json.yuma.bak").exists()


def test_session_end_hook_quarantines_that_session_only(env):
    sid, other = "0bcf2e12-26db-40b0-9a0f-9e5befddea05", "14fec513-7353-4b8b-9f8d-b4870d6fac4c"
    mine = env / "claude" / "proj-a" / sid
    _mk(mine / "scratchpad" / "out.bin", "x" * 400, mtime=time.time())
    keep = env / "claude" / "proj-a" / other
    _mk(keep / "scratchpad" / "y.bin", "y")
    res = claudehooks.session_end({"session_id": sid})
    assert res["action"] == "quarantine" and res["bytes"] == 400 and res["quarantine_run"]
    assert not mine.exists() and keep.exists()
    assert claudehooks.find_session("../x") is None
    assert claudehooks.session_end({"session_id": "nope"})["action"] == "none"


def test_hook_command_reads_stdin(env):
    r = CliRunner().invoke(app, ["hook", "session-end"], input=json.dumps({"session_id": "missing"}))
    assert r.exit_code == 0


# --- dev caches, notifications, completion --------------------------------------------------------

def test_docker_and_podman_size_parsing():
    assert devcache.parse_size("9.017GB") == 9_017_000_000
    assert devcache.parse_size("0B") == 0 and devcache.parse_size("1.5 kB (30%)") == 1500
    lines = '{"Type":"Images","Size":"9GB"}\n{"Type":"Build Cache","Size":"1.2GB","Reclaimable":"1.2GB"}'
    assert devcache.parse_docker_df(lines) == 1_200_000_000
    assert devcache.parse_podman_df('[{"Type":"Images","RawReclaimable":123}]') == 123
    assert devcache.parse_docker_df("not json") is None


def test_cache_dir_takes_the_first_existing_alternative(tmp_path, monkeypatch):
    alt = tmp_path / "miniforge3" / "pkgs"
    alt.mkdir(parents=True)
    c = devcache.DevCache("conda", "conda", [], str(tmp_path / "miniconda3" / "pkgs"), alt_dirs=(str(alt),))
    assert c.cache_dir() == str(alt)


def test_restore_links_in_notifications():
    body = "12 MB quarantined (idle). Undo: yuma restore 20261224-153012-ab12cd"
    assert notify.restore_run_in(body) == "20261224-153012-ab12cd"
    assert notify.parse_url("yuma://restore/20261224-153012-ab12cd") == ("restore", "20261224-153012-ab12cd")
    assert notify.parse_url("yuma://restore/../../etc") is None and notify.parse_url("https://x") is None


def test_url_command_restores_a_run(env, tmp_path, monkeypatch):
    from yuma.quarantine import Quarantine

    monkeypatch.setattr(notify, "toast", lambda *a, **k: True)
    victim = _mk(tmp_path / "v" / "a.txt", "back")
    q = Quarantine()
    with q:
        q.stash("t", str(victim), 4)
    assert not victim.exists()
    r = CliRunner().invoke(app, ["url", f"yuma://restore/{q.run_id}"])
    assert r.exit_code == 0, r.output
    assert victim.read_text() == "back"


def test_completion_helpers():
    assert complete._comma_list(["temp", "logs", "thumbnails"], "temp,t") == ["temp,thumbnails"]
    assert "all" in complete.targets("a")
    assert complete.quarantine_runs("") == [] or isinstance(complete.quarantine_runs(""), list)


# --- lazy console, ensure-free, serve ETag --------------------------------------------------------

def test_brief_runs_never_import_rich(env):
    code = ("import sys;sys.argv=['yuma','history','--brief'];from yuma import cli\n"
            "try:\n cli.main()\nexcept SystemExit:\n pass\nprint('RICH' if any(m.startswith('rich') "
            "for m in sys.modules) else 'NORICH')")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                       env=dict(os.environ))
    assert r.stdout.strip().splitlines()[-1] == "NORICH", r.stdout + r.stderr


def test_lazy_console_applies_settings_when_made():
    c = out.LazyConsole()
    c.quiet = True
    c.print("nothing")  # quiet and never made: rich is not needed
    with c.status("x") as s:
        s.update("y")
    assert object.__getattribute__(c, "_real") is None
    c.quiet = False
    c.width = 123
    assert c.width == 123 and object.__getattribute__(c, "_real") is None
    _ = c.size  # anything else makes the real console, with the settings
    assert object.__getattribute__(c, "_real").width == 123


def test_run_ensure_free_runs_the_command_when_space_is_enough(env):
    r = CliRunner().invoke(app, ["run", "--ensure-free", "1K", "--no-private-temp", "--",
                                 sys.executable, "-c", "print('ran')"])
    assert r.exit_code == 0, r.output


def test_run_ensure_free_strict_stops_when_short(env, monkeypatch):
    monkeypatch.setattr(diskcli, "ensure_free", lambda vol, need, console: 0)
    r = CliRunner().invoke(app, ["run", "--ensure-free", "1T", "--strict", "--no-private-temp", "--",
                                 sys.executable, "-c", "print('ran')"])
    assert r.exit_code == 3 and "ran" not in r.output


def test_status_etag_answers_304(tmp_path):
    import http.client
    import threading

    from yuma.serve import LiveState, make_server

    state = LiveState(Policy(), roots=[str(tmp_path)], interval=60, store_factory=lambda: Store(tmp_path / "s.db"))
    srv = make_server(state, port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", "/api/status")
        r1 = c.getresponse()
        r1.read()
        etag = r1.getheader("ETag")
        assert r1.status == 200 and etag
        c.request("GET", "/api/status", headers={"If-None-Match": etag})
        r2 = c.getresponse()
        r2.read()
        assert r2.status == 304
    finally:
        srv.shutdown()
        state.shutdown()


def test_rescue_interactive_runs_only_the_picked_steps(env, monkeypatch):
    monkeypatch.setattr(out, "can_prompt", lambda: True)
    r42 = env / "r42full"
    _mk(r42 / "x.bin", "x" * 5000, mtime=HOURS_AGO_10)
    _age_tree(r42, HOURS_AGO_10)
    loose = _mk(env / "old.tmp", "l" * 70, mtime=OLD)
    res = CliRunner().invoke(app, ["rescue", "--skip", "caches", "-i", "--explain"], input="2\ny\n")
    assert res.exit_code == 0, res.output
    assert "Why each step is safe" in res.output and "Pick the steps" in res.output
    assert r42.exists() and not loose.exists()  # step 1 (stale) was not picked, step 2 (temp) was


# --- FSEvents (macOS) -----------------------------------------------------------------------------

def test_fsevents_bookmarks_are_sparse_and_found_by_time(tmp_path, monkeypatch):
    from yuma import fsevents

    monkeypatch.setattr(fsevents, "current_id", lambda: 1000)
    with Store(tmp_path / "b.db") as st:
        now = time.time()
        assert fsevents.bookmark(st, now - 7200)
        assert not fsevents.bookmark(st, now - 7200 + 60)  # too soon after the last one
        monkeypatch.setattr(fsevents, "current_id", lambda: 2000)
        assert fsevents.bookmark(st, now - 600)
        assert fsevents.id_before(st, now - 3600) == (round(now - 7200), 1000)
        assert fsevents.id_before(st, now) == (round(now - 600), 2000)
        assert fsevents.id_before(st, now - 9000) is None


@pytest.mark.skipif(not MAC, reason="FSEvents is macOS")
def test_recent_from_fsevents_matches_a_walk(tmp_path):
    from yuma import fsevents, recent

    d = tmp_path / "watched"
    d.mkdir()
    with Store(tmp_path / "f.db") as st:
        t0 = time.time()
        fsevents.bookmark(st, t0)
        time.sleep(1.2)
        (d / "a" / "b").mkdir(parents=True)
        (d / "a" / "b" / "new.bin").write_bytes(b"x" * 5000)
        (d / "top.txt").write_text("t")
        time.sleep(1.5)  # FSEvents writes its history with a short delay
        hours = (time.time() - t0 - 0.5) / 3600
        r = recent.from_fsevents(os.path.realpath(d), hours, store=st)
    w = recent.walk(os.path.realpath(d), hours)
    assert r.method == "fsevents" and (r.files, r.new_bytes) == (w.files, w.new_bytes) == (2, 5001)


def test_recent_without_a_bookmark_falls_back(tmp_path, monkeypatch):
    from yuma import recent

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    (tmp_path / "w").mkdir()
    (tmp_path / "w" / "f.txt").write_text("x")
    r = recent.recent(str(tmp_path / "w"), 1.0, method="auto")
    assert r.method in ("walk", "journal") and r.files == 1


# --- regressions from the safety review -----------------------------------------------------------

def test_session_end_never_purges_the_quarantine(env, tmp_path):
    from yuma.quarantine import Quarantine, list_runs

    old_q = Quarantine()
    victim = _mk(tmp_path / "keep" / "a.txt", "precious")
    with old_q:
        old_q.stash("t", str(victim), 8)
    month = time.time() - 20 * 86400  # older than the default 14 days
    os.utime(old_q.run_dir, (month, month))
    sid = "0bcf2e12-26db-40b0-9a0f-9e5befddea05"
    _mk(env / "claude" / "p" / sid / "x.bin", "x", mtime=time.time())
    claudehooks.session_end({"session_id": sid})
    assert old_q.run_dir.name in {r.name for r in list_runs()}


def test_hook_install_leaves_broken_settings_and_users_bak_alone(env):
    path = claudehooks.settings_path()
    path.parent.mkdir(parents=True)
    path.write_text('{"model": "x",}')  # trailing comma: not JSON
    (path.parent / "settings.json.bak").write_text('{"old": true}')
    with pytest.raises(ValueError, match="not valid JSON"):
        claudehooks.install()
    assert path.read_text() == '{"model": "x",}'
    assert (path.parent / "settings.json.bak").read_text() == '{"old": true}'
    assert claudehooks.state()["readable"] is False
    assert claudehooks.find_session("C:") is None and claudehooks.find_session("..") is None


def test_saved_plan_obeys_skip_and_drops_folders_written_since(env, monkeypatch):
    r42 = env / "r42full"
    _mk(r42 / "x.bin", "x" * 5000, mtime=HOURS_AGO_10)
    _age_tree(r42, HOURS_AGO_10)
    r43 = env / "r43full"
    _mk(r43 / "y.bin", "y" * 5000, mtime=HOURS_AGO_10)
    _age_tree(r43, HOURS_AGO_10)
    loose = _mk(env / "old.tmp", "l" * 70, mtime=OLD)
    _json_run(monkeypatch, ["rescue", "--skip", "caches"])
    time.sleep(0.05)
    (r43 / "new.log").write_text("busy again")  # written after the plan
    res = CliRunner().invoke(app, ["rescue", "--execute", "--plan", "last", "--skip", "temp", "--yes"])
    assert res.exit_code == 0, res.output
    assert not r42.exists()
    assert r43.exists() and (r43 / "y.bin").exists() and "written since the plan" in res.output
    assert loose.exists() and "left out now: temp" in res.output


def test_downloads_keeps_a_file_replaced_after_the_listing(env, tmp_path, monkeypatch):
    from yuma.morecli import remove_paths

    dl = tmp_path / "Downloads"
    f = _mk(dl / "Tool-1.0.dmg", "old" * 100)
    item = downloads.scan(str(dl), min_age_days=30, apps={})[0]
    f.write_text("new download")  # same name, new content, after the list was shown
    freed, locked, _run = remove_paths([item], quarantine=False, keep_days=14, target="downloads",
                                       idle_minutes=30 * 1440)
    assert f.exists() and freed == 0 and locked == 1


def test_py_dev_matches_os_stat_for_high_device_numbers():
    from yuma import macwalk

    assert macwalk.py_dev(0x0100000E) == 0x0100000E
    high = macwalk.py_dev(0x8D336AA8)
    assert high in (0x8D336AA8 - (1 << 32), 0x8D336AA8 - (1 << 32) + (1 << 64))
    if MAC:
        assert macwalk.py_dev(os.stat("/dev").st_dev & 0xFFFFFFFF) == os.stat("/dev").st_dev


# --- fixes after the first round ------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="st_blocks is POSIX")
def test_sparse_file_counts_its_allocated_blocks(tmp_path):
    from yuma.cleaner import disk_size

    img = tmp_path / "disk.img"
    with open(img, "wb") as fh:
        fh.truncate(1024**3)  # 1 GB that holds nothing
        fh.write(b"x" * 4096)
    st = os.lstat(img)
    assert st.st_size == 1024**3 and disk_size(str(img), st) < 10 * 1024**2
    small = _mk(tmp_path / "small.txt", "hi")
    assert disk_size(str(small), os.lstat(small)) == 2  # tiny files keep their logical size
    assert folder_stats(str(tmp_path), depth=1).bytes < 10 * 1024**2


@pytest.mark.skipif(sys.platform == "win32", reason="the in-use index is macOS and Linux")
def test_empty_folder_that_is_a_working_directory_is_not_pruned(tmp_path):
    from yuma.cleaner import clean_target
    from yuma.owners import index_supported
    from yuma.targets import Target

    if not index_supported():
        pytest.skip("no in-use index here")
    root = tmp_path / "t"
    cwd = root / "shell-here"
    other = root / "empty-other"
    _mk(cwd / "old.log", "x")
    _mk(other / "old.log", "y")
    _age_tree(root)
    p = subprocess.Popen([sys.executable, "-c", "import time;print('ok',flush=True);time.sleep(30)"],
                         cwd=str(cwd), stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "ok"
        clean_target(Target("t", [str(root)], "", literal=True), 1, dry_run=False)
    finally:
        p.kill()
        p.wait()
    assert cwd.exists() and not (cwd / "old.log").exists()  # its old file goes, the folder stays
    assert not other.exists()


def test_session_end_keeps_a_session_resumed_elsewhere(env):
    sid = "2a8e1c44-0d1f-4c55-8f0e-5d2b7f9a0c11"
    sess = env / "claude" / "proj" / sid
    _mk(sess / "scratchpad" / "x.bin", "x")
    p = subprocess.Popen([sys.executable, "-c", "import time;print('ok',flush=True);time.sleep(30)",
                          "--resume", sid], stdout=subprocess.PIPE, text=True)
    try:
        assert p.stdout.readline().strip() == "ok"
        res = claudehooks.session_end({"session_id": sid})
    finally:
        p.kill()
        p.wait()
    assert res["action"] == "kept" and sess.exists()


def test_adaptive_tick_runs_when_the_system_drive_is_low(env, tmp_path, monkeypatch):
    import collections
    import shutil

    pol = Policy(interval_minutes=10, low_disk_gb=10)
    with Store(tmp_path / "s.db") as st:
        now = time.time()
        watch.plan_next_tick(pol, st, watch.TickReport(snapshot=None), now)
        usage = collections.namedtuple("usage", "total used free")
        monkeypatch.setattr(shutil, "disk_usage",
                            lambda p: usage(100 * GB, 99 * GB, GB) if str(p) != str(env) else usage(100 * GB, 0, 99 * GB))
        assert watch.adaptive_due(pol, st, now + 60, [str(env)])[0]


def test_simulators_hidden_without_their_folder(tmp_path):
    c = devcache.DevCache("simulators", sys.executable, [], str(tmp_path / "nope"), needs_dir=True)
    assert devcache._measure_cache(c) is None


# --- app launcher ---------------------------------------------------------------------------------

def test_icon_assets_exist_and_parse():
    import struct

    from yuma import launcher

    png = (launcher.ASSETS / "yuma.png").read_bytes()
    assert png[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", png[16:24]) == (512, 512)
    ico = (launcher.ASSETS / "yuma.ico").read_bytes()
    assert struct.unpack("<HHH", ico[:6]) == (0, 1, 6)
    icns = (launcher.ASSETS / "yuma.icns").read_bytes()
    assert icns[:4] == b"icns" and struct.unpack(">I", icns[4:8])[0] == len(icns)


@pytest.mark.skipif(not MAC, reason="the .app bundle is macOS")
def test_mac_app_bundle_is_written_and_removed(tmp_path, monkeypatch):
    import plistlib

    from yuma import launcher

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(launcher.subprocess, "run", lambda *a, **k: None)  # no Launch Services / Spotlight calls
    launcher.install()
    app = tmp_path / "Applications" / "Yuma.app"
    info = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
    assert info["CFBundleIdentifier"] == launcher.BUNDLE_ID and info["CFBundleIconFile"] == "yuma.icns"
    script = app / "Contents" / "MacOS" / "yuma-launch"
    assert os.access(script, os.X_OK) and "'-m' 'yuma' 'app' 'open'" in script.read_text()
    assert (app / "Contents" / "Resources" / "yuma.icns").exists() and launcher.is_installed()
    assert launcher.uninstall() == [str(app)] and not app.exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the .desktop entry is Linux")
def test_linux_desktop_entry_is_written_and_removed(tmp_path, monkeypatch):
    from yuma import launcher

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "share"))
    launcher.install()
    desk = tmp_path / "share" / "applications" / "yuma.desktop"
    text = desk.read_text()
    assert "Name=Yuma" in text and "Icon=yuma" in text and "app open" in text
    assert (tmp_path / "share" / "icons" / "hicolor" / "512x512" / "apps" / "yuma.png").exists()
    assert len(launcher.uninstall()) == 2 and not desk.exists()


@pytest.mark.skipif(sys.platform != "win32", reason="the Start menu shortcut is Windows")
def test_windows_start_menu_shortcut(tmp_path, monkeypatch):
    from yuma import launcher

    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    launcher.install()
    lnk = launcher.windows_start_menu_lnk()
    assert lnk.exists() and lnk.read_bytes()[:4] == b"L\x00\x00\x00"  # a shell link
    assert str(lnk) in launcher.uninstall() and not lnk.exists()


def test_desktop_exec_quoting():
    from yuma import launcher

    line = launcher._desktop_exec(["/opt/my env/python", "-m", "yuma", "100%"])
    assert line == '"/opt/my env/python" -m yuma 100%%'


def test_open_dashboard_reuses_a_running_one_and_starts_one_otherwise(env, monkeypatch):
    from yuma import launcher

    opened, started = [], []
    monkeypatch.setattr("yuma.platforms.open_in_default_app", lambda url: opened.append(url))
    monkeypatch.setattr(launcher, "_probe", lambda port, timeout=1.0: "yuma" if port == 8767 else "other")
    assert launcher.open_dashboard() == "http://localhost:8767/" and opened == ["http://localhost:8767/"]
    states = {8766: ["free", "yuma"]}

    def probe(port, timeout=1.0):
        seq = states.get(port, ["other"])
        return seq.pop(0) if len(seq) > 1 else seq[0]

    monkeypatch.setattr(launcher, "_probe", probe)
    monkeypatch.setattr(launcher.subprocess, "Popen", lambda cmd, **kw: started.append(cmd))
    assert launcher.open_dashboard(browser=False) == "http://localhost:8766/"
    assert started and "--idle-exit" in started[0] and started[0][-2:] == ["--idle-exit", "30"]


def test_serve_idle_clock(tmp_path):
    from yuma.serve import LiveState

    state = LiveState(Policy(), roots=[str(tmp_path)], interval=60, store_factory=lambda: Store(tmp_path / "i.db"))
    try:
        state.last_activity -= 120
        assert state.idle_for() >= 120
        state.open_streams = 1
        assert state.idle_for() == 0.0
    finally:
        state.shutdown()
