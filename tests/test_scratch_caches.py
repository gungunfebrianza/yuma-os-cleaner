"""Tests for `yuma scratch` (idle Claude Code sessions) and `yuma caches` (package-manager caches).
All run in isolated temp dirs; nothing touches real user data or runs a real package manager."""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yuma import devcache, scratch
from yuma.cli import app
from yuma.devcache import DevCache

OLD = time.time() - 30 * 86400
S1 = "0bcf2e12-26db-40b0-9a0f-9e5befddea05"
S2 = "14fec513-7353-4b8b-9f8d-b4870d6fac4c"


def _mk(path: Path, content: str = "x", mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.utime(path, (mtime, mtime))
    return path


def _age_tree(root: Path, mtime: float = OLD) -> None:
    for dirpath, _dirs, _files in os.walk(root, topdown=False):
        os.utime(dirpath, (mtime, mtime))


@pytest.fixture
def claude_tmp(tmp_path, monkeypatch):
    temp = tmp_path / "temp"
    root = temp / "claude"
    root.mkdir(parents=True)
    monkeypatch.setenv("TEMP", str(temp))
    monkeypatch.setenv("TMP", str(temp))
    monkeypatch.setenv("TMPDIR", str(temp))  # the temp folder on macOS
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    return root


def _layout(root: Path):
    idle = root / "D--proj-a" / S1
    _mk(idle / "scratchpad" / "big.bin", "x" * 100)
    _mk(idle / "tasks" / "t.output", "y" * 10)
    _age_tree(idle)
    active = root / "D--proj-a" / S2
    _mk(active / "scratchpad" / "old.txt", "z" * 7)  # old file inside a session used today
    _mk(active / "tasks" / "now.output", "n", mtime=time.time())
    internal = root / "bundled-skills" / "2.1.300"
    _mk(internal / "skill.md", "s" * 50)
    _age_tree(internal)
    return idle, active, internal


def test_find_sessions_only_uuid_folders_and_split_by_activity(claude_tmp):
    idle, active, _internal = _layout(claude_tmp)
    assert scratch.scratch_root() == str(claude_tmp)
    sessions = scratch.find_sessions(str(claude_tmp))
    assert {s.path for s in sessions} == {str(idle), str(active)}
    old, live = scratch.split(sessions, 3)
    assert [s.path for s in old] == [str(idle)]
    assert [s.path for s in live] == [str(active)]
    assert old[0].bytes == 110 and old[0].files == 2


def test_scratch_dry_run_changes_nothing(claude_tmp):
    idle, active, internal = _layout(claude_tmp)
    result = CliRunner().invoke(app, ["scratch"])
    assert result.exit_code == 0, result.output
    assert "Dry-run" in result.output
    assert idle.exists() and active.exists() and internal.exists()


def test_scratch_execute_removes_idle_session_whole_and_keeps_the_rest(claude_tmp):
    idle, active, internal = _layout(claude_tmp)
    result = CliRunner().invoke(app, ["scratch", "--execute", "--yes"])
    assert result.exit_code == 0, result.output
    assert not idle.exists()
    assert (active / "scratchpad" / "old.txt").exists()  # never part of a live session
    assert (internal / "skill.md").exists()
    assert "1 of 1 session folder(s) removed" in result.output


def test_scratch_confirm_abort_keeps_files(claude_tmp):
    idle, _active, _internal = _layout(claude_tmp)
    result = CliRunner().invoke(app, ["scratch", "--execute"], input="n\n")
    assert "Aborted" in result.output
    assert (idle / "scratchpad" / "big.bin").exists()


def test_scratch_does_not_follow_junction_inside_session(claude_tmp, tmp_path):
    outside = tmp_path / "outside_precious"
    precious = _mk(outside / "keep.txt")
    session = claude_tmp / "D--proj-b" / S1
    _mk(session / "f.tmp")
    link = session / "link"
    proc = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, text=True)
    if proc.returncode != 0:
        pytest.skip(f"cannot create junction: {proc.stderr}")
    # A fresh junction counts as activity and its own mtime cannot be set here, so use age 0.
    result = CliRunner().invoke(app, ["scratch", "--execute", "--yes", "--min-age-days", "0"])
    assert result.exit_code == 0, result.output
    assert precious.exists()
    assert not (session / "f.tmp").exists()


# ---- caches ----------------------------------------------------------------

def _fake_cache(tmp_path: Path, monkeypatch, script: str, name: str = "fake") -> Path:
    cache_dir = tmp_path / f"{name}-cache"
    _mk(cache_dir / "pkg" / "a.tgz", "a" * 300)
    _mk(cache_dir / "index", "i" * 20)
    monkeypatch.setattr(devcache, "CACHES", {name: DevCache(
        name, sys.executable, ["-c", script, str(cache_dir)], str(cache_dir))})
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    return cache_dir


def test_caches_default_only_shows_sizes(tmp_path, monkeypatch):
    cache_dir = _fake_cache(tmp_path, monkeypatch, "import shutil,sys; shutil.rmtree(sys.argv[1] + '/pkg')")
    result = CliRunner().invoke(app, ["caches"])
    assert result.exit_code == 0, result.output
    assert "320.0 B" in result.output
    assert (cache_dir / "pkg" / "a.tgz").exists()


def test_caches_execute_runs_tool_and_counts_folder_shrink(tmp_path, monkeypatch):
    cache_dir = _fake_cache(tmp_path, monkeypatch, "import shutil,sys; shutil.rmtree(sys.argv[1] + '/pkg')")
    result = CliRunner().invoke(app, ["caches", "--execute", "--yes"])
    assert result.exit_code == 0, result.output
    assert not (cache_dir / "pkg").exists()
    assert (cache_dir / "index").exists()
    assert "Total freed: 300.0 B" in result.output


def test_caches_tool_failure_is_reported_not_counted(tmp_path, monkeypatch):
    _fake_cache(tmp_path, monkeypatch, "import sys; print('cache is locked'); sys.exit(3)")
    result = CliRunner().invoke(app, ["caches", "--execute", "--yes"])
    assert "exit 3" in result.output and "cache is locked" in result.output
    assert "Total freed: 0.0 B" in result.output


def test_caches_missing_tool_is_skipped(tmp_path, monkeypatch):
    cache_dir = tmp_path / "orphan-cache"
    _mk(cache_dir / "x", "x" * 5)
    monkeypatch.setattr(devcache, "CACHES", {"ghost": DevCache(
        "ghost", "no-such-tool-yuma-test", ["clean"], str(cache_dir))})
    result = CliRunner().invoke(app, ["caches", "--execute", "--yes"])
    assert "not installed" in result.output
    assert "Nothing to clear" in result.output
    assert (cache_dir / "x").exists()


def test_caches_unknown_name_is_an_error():
    result = CliRunner().invoke(app, ["caches", "--only", "maven"])
    assert result.exit_code == 1
    assert "Unknown cache" in result.output


# ---- yuma watch: scratch and caches in the tick --------------------------------

from yuma.policy import Policy, PolicyError, _parse, pause, resume  # noqa: E402
from yuma.store import Store  # noqa: E402
from yuma.watch import tick  # noqa: E402


def _tick(tmp_path, pol, **kw):
    kw.setdefault("procs_fn", lambda: [])
    kw.setdefault("idle_fn", lambda: 10_000)
    kw.setdefault("quarantine_base", tmp_path / "q")
    store = kw.pop("store", None) or Store(tmp_path / "x.db")
    return tick(pol, store, roots=[str(tmp_path / "temp")], **kw), store


def test_watch_quarantines_idle_sessions_when_user_is_idle(claude_tmp, tmp_path):
    idle, active, internal = _layout(claude_tmp)
    rep, store = _tick(tmp_path, Policy(scratch_mode="quarantine", min_gain_mb=0))
    assert not idle.exists()
    assert (active / "scratchpad" / "old.txt").exists() and internal.exists()
    assert any("1 session(s)" in m for m in rep.extras)
    assert any(e["key"] == "claude-scratch" and e["kind"] == "action" for e in store.events())


def test_watch_waits_while_user_is_active_and_when_paused(claude_tmp, tmp_path):
    idle, _active, _internal = _layout(claude_tmp)
    rep, store = _tick(tmp_path, Policy(scratch_mode="delete", min_gain_mb=0), idle_fn=lambda: 0.0)
    assert idle.exists() and any("waiting" in m for m in rep.extras)
    pause("test")
    try:
        _tick(tmp_path, Policy(scratch_mode="delete", min_gain_mb=0), store=store, force=True)
    finally:
        resume()
    assert idle.exists()


def test_watch_default_only_suggests_scratch_once_per_cooldown(claude_tmp, tmp_path):
    idle, _active, _internal = _layout(claude_tmp)
    toasts = []
    pol = Policy(min_gain_mb=0)
    rep, store = _tick(tmp_path, pol, notify=lambda t, b: toasts.append(b))
    assert idle.exists()
    assert any("yuma scratch --execute" in b for b in toasts)
    _tick(tmp_path, pol, store=store, force=True, notify=lambda t, b: toasts.append(b))
    assert len([e for e in store.events() if e["kind"] == "suggest" and e["key"] == "claude-scratch"]) == 1


def test_watch_dry_run_touches_nothing(claude_tmp, tmp_path):
    idle, _active, _internal = _layout(claude_tmp)
    rep, store = _tick(tmp_path, Policy(scratch_mode="delete", min_gain_mb=0), dry_run=True)
    assert idle.exists()
    assert any(e["dry_run"] and e["key"] == "claude-scratch" for e in store.events())


def test_watch_clears_caches_when_idle_then_waits_caches_every_days(claude_tmp, tmp_path, monkeypatch):
    cache_dir = _fake_cache(tmp_path, monkeypatch, "import shutil,sys; shutil.rmtree(sys.argv[1] + '/pkg')")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    pol = Policy(caches_mode="clear", caches_gb=0, scratch_mode="observe")
    rep, store = _tick(tmp_path, pol, caches=list(devcache.CACHES.values()))
    assert not (cache_dir / "pkg").exists()
    assert any("cleared package caches" in m for m in rep.extras)
    _mk(cache_dir / "pkg" / "b.tgz", "b" * 300)
    _tick(tmp_path, pol, store=store, force=True, caches=list(devcache.CACHES.values()))
    assert (cache_dir / "pkg" / "b.tgz").exists()  # once per caches_every_days


def test_watch_never_clears_caches_while_user_is_active_even_when_disk_is_low(claude_tmp, tmp_path, monkeypatch):
    cache_dir = _fake_cache(tmp_path, monkeypatch, "import shutil,sys; shutil.rmtree(sys.argv[1] + '/pkg')")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    pol = Policy(caches_mode="clear", caches_gb=0, scratch_mode="observe", low_disk_gb=10**9)
    rep, _store = _tick(tmp_path, pol, idle_fn=lambda: 0.0, caches=list(devcache.CACHES.values()))
    assert rep.trigger == "emergency"
    assert (cache_dir / "pkg" / "a.tgz").exists()
    assert any("waiting" in m for m in rep.extras)


def test_watch_skips_caches_unless_passed(claude_tmp, tmp_path, monkeypatch):
    cache_dir = _fake_cache(tmp_path, monkeypatch, "import shutil,sys; shutil.rmtree(sys.argv[1])")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    rep, _store = _tick(tmp_path, Policy(caches_mode="clear", caches_gb=0, scratch_mode="observe"))
    assert cache_dir.exists() and not rep.extras


def test_policy_rejects_bad_scratch_and_caches_modes():
    with pytest.raises(PolicyError):
        _parse({"general": {"scratch_mode": "nuke"}})
    with pytest.raises(PolicyError):
        _parse({"general": {"caches_mode": "delete"}})
    pol = _parse({"general": {"scratch_mode": "quarantine", "caches_mode": "clear", "caches_gb": 5}})
    assert (pol.scratch_mode, pol.caches_mode, pol.caches_gb) == ("quarantine", "clear", 5.0)
