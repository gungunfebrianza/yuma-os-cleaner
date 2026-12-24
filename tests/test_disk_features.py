"""Tests for the disk features: audit summaries, --json/--brief output, scratch hours/filters/liveness,
stale folders, rebuildable builds, recent, relocate, pagefile, disk-drop alert, status and rescue.
All run in isolated temp dirs; nothing touches real user data, runs a package manager or edits the registry."""
import gzip
import json
import os
import struct
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yuma import builds, diskcli, live, out, pagefile, recent, relocate, scratch, stale
from yuma.audit import AuditLogger
from yuma.cli import app
from yuma.detect import detect
from yuma.policy import Policy
from yuma.snapshot import FamilyStat, Snapshot, take_snapshot

OLD = time.time() - 30 * 86400
HOURS_AGO_10 = time.time() - 10 * 3600
S1 = "0bcf2e12-26db-40b0-9a0f-9e5befddea05"
S2 = "14fec513-7353-4b8b-9f8d-b4870d6fac4c"
S3 = "2a8e1c44-0d1f-4c55-8f0e-5d2b7f9a0c11"
GB = 1024**3


def _mk(path: Path, content: str = "x", mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.utime(path, (mtime, mtime))
    return path


def _age_tree(root: Path, mtime: float = OLD) -> None:
    for dirpath, _dirs, _files in os.walk(root, topdown=False):
        os.utime(dirpath, (mtime, mtime))


@pytest.fixture
def env(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    (temp / "claude").mkdir(parents=True)
    monkeypatch.setenv("TEMP", str(temp))
    monkeypatch.setenv("TMP", str(temp))
    monkeypatch.setenv("TMPDIR", str(temp))  # the temp folder on macOS
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    for mod in (diskcli, scratch):
        monkeypatch.setattr(mod, "temp_roots", lambda: [str(temp)])
    monkeypatch.setattr(diskcli.devcache, "survey", lambda caches, *_a, **_k: [])  # never a real package manager
    return temp


def _json(result) -> dict:
    assert result.exit_code == 0, result.output
    return json.loads(result.output.strip().splitlines()[-1])


# --- audit -----------------------------------------------------------------------------------

def test_audit_writes_one_summary_per_target_and_gzipped_detail(tmp_path):
    a = AuditLogger(tmp_path)
    top = os.path.join(os.path.abspath(os.sep), "Users", "u", "Temp", "r42full")
    for i in range(500):
        a.log_delete("temp", os.path.join(top, f"f{i}.bin"), 10)
    a.log_delete("caches", os.path.join(os.path.abspath(os.sep), "x", "npm-cache"), 1000)
    a.flush()
    lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    assert len(lines) == 2
    temp = json.loads(lines[0])
    assert temp["files"] == 500 and temp["size"] == 5000
    assert temp["top"][0][0].endswith("r42full")
    detail = list((tmp_path / "runs").glob("*.jsonl.gz"))
    assert len(detail) == 1
    with gzip.open(detail[0], "rt") as f:
        assert sum(1 for _ in f) == 501
    entries = AuditLogger(tmp_path).read_since(1)
    assert sum(e["files"] for e in entries) == 501


def test_audit_compacts_a_legacy_per_file_log_once(tmp_path):
    legacy = tmp_path / "audit.jsonl"
    with open(legacy, "w") as f:
        for i in range(20000):
            f.write(json.dumps({"ts": "2026-10-28T10:00:00", "target": "temp", "path": f"C:\\t\\{i}.bin",
                                "size": 100}) + "\n")
    assert legacy.stat().st_size > 1024**2
    a = AuditLogger(tmp_path)
    lines = legacy.read_text().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["files"] == 20000 and json.loads(lines[0])["size"] == 2_000_000
    assert list((tmp_path / "runs").glob("legacy-*.jsonl.gz"))
    AuditLogger(tmp_path)  # second open leaves the summary alone
    assert legacy.read_text().splitlines() == lines
    a.flush()


# --- output modes ----------------------------------------------------------------------------

def test_setup_strips_global_flags_and_keeps_startup_json():
    try:
        assert out.setup(["yuma", "scratch", "--brief"], []) == ["yuma", "scratch"]
        assert out.mode() == "brief"
        out._base = "human"
        out.set_mode("human")
        assert out.setup(["yuma", "--json", "status"], []) == ["yuma", "status"]
        assert out.is_json()
        out._base = "human"
        out.set_mode("human")
        assert out.setup(["yuma", "startup", "list", "--json"], []) == ["yuma", "startup", "list", "--json"]
        assert out.mode() == "human"
        argv = ["yuma", "run", "--app", "x", "--", "npm", "test", "--json"]
        assert out.setup(argv, []) == argv
    finally:
        out._base = "human"
        out.set_mode("human")


def test_json_mode_prints_one_object_and_require_yes_fails_fast(env, monkeypatch):
    monkeypatch.setattr(out, "_base", "json")
    res = CliRunner().invoke(app, ["stale"])
    data = _json(res)
    assert data["ok"] and data["summary"].startswith("stale:")
    res = CliRunner().invoke(app, ["stale", "--execute"])
    assert res.exit_code == out.EXIT_NEEDS_YES
    assert json.loads(res.output.strip())["error"].startswith("needs --yes")


def test_can_prompt_false_for_closed_stdin(monkeypatch):
    class Closed:
        closed = True
    monkeypatch.setattr("sys.stdin", Closed())
    assert out.can_prompt() is False


# --- live and scratch ------------------------------------------------------------------------

def test_users_many_bisects_to_the_held_folder(monkeypatch, tmp_path):
    held = str(tmp_path / "b" / "f")
    calls = []

    def fake_owners(paths):
        calls.append(len(paths))
        return [(4242, "tail.exe")] if held in paths else []
    monkeypatch.setattr(live, "owners_of", fake_owners)
    items = [(str(tmp_path / n), [str(tmp_path / n / "f")]) for n in "abcdefgh"]
    users = live.users_many(items, [])
    assert users[1] == ["tail.exe(4242)"]
    assert all(u == [] for i, u in enumerate(users) if i != 1)
    assert len(calls) < len(items)  # fewer questions than folders


@pytest.mark.skipif(sys.platform != "win32", reason="Git Bash /c/... paths exist only on Windows")
def test_users_many_matches_posix_style_arguments_and_cwd(tmp_path):
    folder = tmp_path / "sess"
    drive, rest = os.path.splitdrive(str(folder / "tasks" / "x.output"))
    posix = "/" + drive[0].lower() + rest.replace("\\", "/")
    procs = [live.Proc(1, "tail.exe", "", [live._norm(posix)]), live.Proc(2, "bash", live._norm(str(folder)), [])]
    assert live.users_many([(str(folder), [])], procs)[0] == ["tail.exe(1)", "bash(2)"]


def _sessions(root: Path):
    a = root / "D--Day-One-Claude-Code-amso" / S1
    _mk(a / "scratchpad" / "p51" / "target.bin", "x" * 300, mtime=HOURS_AGO_10)
    _age_tree(a, HOURS_AGO_10)
    b = root / "D--Day-One-Claude-Code-vademikum" / S2
    _mk(b / "tasks" / "t.output", "y" * 50, mtime=HOURS_AGO_10)
    _age_tree(b, HOURS_AGO_10)
    c = root / "D--Day-One-Claude-Code-vademikum" / S3
    _mk(c / "scratchpad" / "now.txt", "z", mtime=time.time())
    return a, b, c


def test_scratch_hours_window_project_filter_and_transcript(env, tmp_path):
    a, b, c = _sessions(env / "claude")
    sessions = scratch.find_sessions(str(env / "claude"))
    idle_days, _ = scratch.split(sessions, 3)
    assert idle_days == []  # 10 hours is not 3 days
    idle_h, _ = scratch.split(sessions, 3, min_idle_hours=6)
    assert {s.path for s in idle_h} == {str(a), str(b)}
    assert [s.path for s in scratch.select(sessions, ["amso"])] == [str(a)]
    assert [s.path for s in scratch.select(sessions, ids=[S2[:8]])] == [str(b)]
    assert str(b) not in {s.path for s in scratch.select(sessions, exclude=[S2[:8]])}
    # a conversation turn touches the transcript: the session is not idle any more
    _mk(tmp_path / "claude-config" / "projects" / "D--Day-One-Claude-Code-vademikum" / f"{S2}.jsonl", "{}",
        mtime=time.time())
    idle_h, _ = scratch.split(scratch.find_sessions(str(env / "claude")), 3, min_idle_hours=6)
    assert {s.path for s in idle_h} == {str(a)}
    assert idle_h[0].biggest(1)[0][0] == os.path.join("scratchpad", "p51")


def test_scratch_live_session_is_never_idle(env):
    a, _b, _c = _sessions(env / "claude")
    sessions = scratch.find_sessions(str(env / "claude"))
    for s in sessions:
        if s.path == str(a):
            s.users = ["tail.exe(1)"]
    idle, active = scratch.split(sessions, 0, min_idle_hours=1)
    assert str(a) in {s.path for s in active}
    assert str(a) not in {s.path for s in idle}


def test_scratch_cli_removes_only_the_chosen_project(env):
    a, b, c = _sessions(env / "claude")
    res = CliRunner().invoke(app, ["scratch", "--project", "amso", "--min-idle-hours", "6", "--execute", "--yes"])
    assert res.exit_code == 0, res.output
    assert not a.exists()
    assert b.exists() and c.exists()


# --- stale -----------------------------------------------------------------------------------

def test_stale_removes_idle_folders_whole_and_keeps_recent(env):
    r42 = env / "r42full"
    _mk(r42 / "a" / "big.bin", "x" * 1000, mtime=HOURS_AGO_10)
    _age_tree(r42, HOURS_AGO_10)
    busy = env / "r48full"
    _mk(busy / "old.bin", "o" * 10, mtime=HOURS_AGO_10)
    _mk(busy / "new.bin", "n", mtime=time.time())
    folders = stale.find_folders([str(env)])
    assert "claude" not in {f.name for f in folders}
    old, recent_ = stale.split(folders, 6, [])
    assert [f.name for f in old] == ["r42full"]
    res = CliRunner().invoke(app, ["stale", "--idle-hours", "6", "--execute", "--yes"])
    assert res.exit_code == 0, res.output
    assert not r42.exists()
    assert (busy / "old.bin").exists()


# --- builds ----------------------------------------------------------------------------------

def _builds_layout(base: Path):
    target = base / "proj" / "target"
    _mk(target / "CACHEDIR.TAG", builds.CACHEDIR_SIGNATURE.decode() + "\n", mtime=HOURS_AGO_10)
    _mk(target / "debug" / "app.pdb", "p" * 2000, mtime=HOURS_AGO_10)
    nxt = base / "web" / ".next"
    _mk(nxt / "cache" / "x.pack", "n" * 500, mtime=HOURS_AGO_10)
    nm = base / "web" / "node_modules"
    _mk(nm / ".cache" / "babel.json", "b" * 100, mtime=HOURS_AGO_10)
    _mk(nm / "left-pad" / "index.js", "keep", mtime=HOURS_AGO_10)
    fake = base / "notacache"
    _mk(fake / "CACHEDIR.TAG", "something else", mtime=HOURS_AGO_10)
    _age_tree(base, HOURS_AGO_10)
    return target, nxt, nm, fake


def test_find_builds_kinds_and_tag_signature(tmp_path):
    target, nxt, nm, fake = _builds_layout(tmp_path)
    found = {b.path: b.kind for b in builds.find_builds([str(tmp_path)])}
    assert found[str(target)] == "cargo target"
    assert found[str(nxt)] == "next.js build"
    assert found[str(nm / ".cache")] == "node_modules cache"
    assert str(fake) not in found
    assert not any("left-pad" in p for p in found)
    assert builds.find_builds([str(tmp_path)], skip_under=[str(tmp_path / "proj")]) and \
        str(target) not in {b.path for b in builds.find_builds([str(tmp_path)], skip_under=[str(tmp_path / "proj")])}


def test_builds_cli_removes_rebuildable_only(env, tmp_path):
    target, nxt, nm, fake = _builds_layout(tmp_path / "code")
    res = CliRunner().invoke(app, ["builds", "--path", str(tmp_path / "code"), "--no-temp", "--min-mb", "0",
                                   "--execute", "--yes"])
    assert res.exit_code == 0, res.output
    assert not target.exists() and not nxt.exists() and not (nm / ".cache").exists()
    assert (nm / "left-pad" / "index.js").exists() and (fake / "CACHEDIR.TAG").exists()


def test_task_output_named_by_a_process_is_kept(env):
    sess = env / "claude" / "D--p" / S1
    big = _mk(sess / "tasks" / "b1.output", "o" * 2048, mtime=HOURS_AGO_10)
    found = builds.find_task_outputs([str(env)], min_mb=0.001)
    assert [b.path for b in found] == [str(big)]
    ok, busy = builds.split(found, 30, [live.Proc(9, "tail.exe", "", [live._norm(str(big))])])
    assert ok == [] and busy[0].users == ["tail.exe(9)"]
    ok, _ = builds.split(found, 30, [])
    assert [b.path for b in ok] == [str(big)]


# --- recent ----------------------------------------------------------------------------------

def test_recent_walk_splits_new_from_changed(tmp_path):
    _mk(tmp_path / "proj" / "db" / "chroma.sqlite3", "d" * 400, mtime=time.time())
    old_created = tmp_path / "proj" / "db" / "chroma.sqlite3"
    _mk(tmp_path / "proj" / "old.txt", "o", mtime=OLD)
    r = recent.walk(str(tmp_path) + os.sep, 1, depth=2)
    assert r.files == 1 and old_created.exists()
    assert r.new_bytes + r.modified_bytes == 400


def test_recent_parse_records_reads_v2_records():
    ft = int((time.time() + recent.EPOCH_DIFF) * 10_000_000)
    name = "a.bin".encode("utf-16-le")

    def record(ref, reason, attrs=0):
        head = recent._RECORD.pack(recent._RECORD.size + len(name), 2, 0, ref, 5, 0, ft, reason, 0, 0, attrs,
                                   len(name), recent._RECORD.size)
        return head + name
    buf = struct.pack("<q", 999) + record(1, 0x100) + record(1, 0x2) + record(2, 0x2, attrs=0x10) + record(3, 0x200)
    nxt, recs = recent.parse_records(buf, time.time() - 60)
    assert nxt == 999
    assert recs[1][1] is True and recs[1][2] is False  # created, still there
    assert 2 not in recs  # folders are skipped
    assert recs[3][2] is True  # deleted


# --- relocate --------------------------------------------------------------------------------

class FakeReg:
    def __init__(self, values):
        self.values = dict(values)

    def get(self, name):
        return self.values.get(name)

    def set(self, name, value, kind=relocate.REG_EXPAND_SZ):
        self.values[name] = (value, kind)

    def delete(self, name):
        self.values.pop(name, None)


def test_relocate_apply_and_undo_restore_originals(env, tmp_path, monkeypatch):
    monkeypatch.setattr(relocate, "broadcast", lambda: None)
    reg = FakeReg({"TEMP": (r"%USERPROFILE%\AppData\Local\Temp", relocate.REG_EXPAND_SZ)})
    base = str(tmp_path / "D" / "yuma-redirect")
    changes = relocate.plan(base, ["temp", "cargo"], reg)
    assert [c.var for c in changes] == ["TEMP", "TMP", "CARGO_TARGET_DIR"]
    applied = relocate.apply(changes, reg)
    assert len(applied) == 3 and reg.values["CARGO_TARGET_DIR"][0] == os.path.join(base, "cargo-target")
    assert os.path.isdir(os.path.join(base, "temp"))
    relocate.apply(relocate.plan(base, ["temp"], reg), reg)  # again: originals are not overwritten
    restored = dict(relocate.undo(reg))
    assert reg.values["TEMP"][0] == r"%USERPROFILE%\AppData\Local\Temp"
    assert "TMP" not in reg.values and "CARGO_TARGET_DIR" not in reg.values
    assert restored["TMP"] == "(removed)"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only command")
def test_relocate_cli_plan_only_without_to(env):
    res = CliRunner().invoke(app, ["relocate", "--only", "cargo", "--execute", "--yes"])
    assert res.exit_code == 0, res.output
    assert "Plan only" in res.output


# --- pagefile --------------------------------------------------------------------------------

def test_pagefile_suggests_from_peak_use():
    pi = pagefile.info(query=lambda: {"auto": True, "usage": [
        {"Name": r"D:\pagefile.sys", "AllocatedBaseSize": 26000, "CurrentUsage": 2400, "PeakUsage": 4400}]},
        files=lambda: [(r"D:\pagefile.sys", 26 * GB)])
    assert pi.files[0].peak == 4400 * pagefile.MB
    pi.uptime_s = 2 * 86400  # a CI runner booted minutes ago, and suggestion() waits 6 h after a boot
    size, gain = pi.suggestion()
    assert size == 2 * 4400 * pagefile.MB and gain == 26 * GB - size
    small = pagefile.info(query=lambda: {}, files=lambda: [(r"C:\pagefile.sys", 4 * GB)])
    assert small.suggestion() is None


# --- watch: sessions as families, disk-drop alert --------------------------------------------

def test_snapshot_lists_claude_sessions_as_families(env):
    _sessions(env / "claude")
    snap = take_snapshot([str(env)], full=True)
    names = [f for f in snap.families if f.startswith("claude:")]
    assert f"claude:D--Day-One-Claude-Code-amso/{S1[:8]}" in names and len(names) == 3


def test_disk_drop_alert_names_the_growers():
    t = time.time()
    ref = Snapshot(ts=t - 3 * 3600, full=True, free_bytes=30 * GB, disk_bytes=200 * GB,
                   families={"r42full": FamilyStat("r42full", bytes=1 * GB)})
    cur = Snapshot(ts=t, full=True, free_bytes=20 * GB, disk_bytes=200 * GB,
                   families={"r42full": FamilyStat("r42full", bytes=2 * GB),
                             "claude:p/b07f486c": FamilyStat("claude:p/b07f486c", bytes=8 * GB)})
    alerts = [a for a in detect([ref], cur, Policy()) if a.kind == "disk-drop"]
    assert len(alerts) == 1
    assert "claude:p/b07f486c +8.0 GB" in alerts[0].message and "r42full +1.0 GB" in alerts[0].message


# --- status and rescue -----------------------------------------------------------------------

def test_status_json_has_every_area(env, monkeypatch):
    _sessions(env / "claude")
    monkeypatch.setattr(out, "_base", "json")
    data = _json(CliRunner().invoke(app, ["status", "--idle-hours", "6"]))
    assert {"drives", "temp", "scratch", "caches", "rescue_bytes"} <= data.keys()
    assert data["scratch"]["sessions"] == 3 and data["temp"]["bytes"] == 0


def test_rescue_plan_then_execute(env):
    a, b, c = _sessions(env / "claude")
    r42 = env / "r42full"
    _mk(r42 / "x.bin", "x" * 5000, mtime=HOURS_AGO_10)
    _age_tree(r42, HOURS_AGO_10)
    loose = _mk(env / "old.tmp", "l" * 70, mtime=OLD)
    fresh = _mk(env / "fresh.tmp", "f", mtime=time.time())
    plan = CliRunner().invoke(app, ["rescue", "--skip", "caches"])
    assert plan.exit_code == 0, plan.output
    assert r42.exists() and loose.exists()
    res = CliRunner().invoke(app, ["rescue", "--skip", "caches", "--execute", "--yes"])
    assert res.exit_code == 0, res.output
    assert not r42.exists() and not loose.exists() and not a.exists() and not b.exists()
    assert fresh.exists() and c.exists()
    assert "rescue: freed" in res.output
