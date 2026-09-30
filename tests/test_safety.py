"""Safety tests: run in an isolated temp dir, never touch real user data."""
import os
import subprocess
import time
from pathlib import Path

import pytest

from yuma.cleaner import clean_target, is_excluded
from yuma.quarantine import Quarantine, restore
from yuma.targets import Target

OLD = time.time() - 30 * 86400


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
    return r


def _target():
    return Target(name="t", paths=["%YUMA_TEST_ROOT%"], description="test")


def test_age_filter(root):
    old = _mk(root / "old.tmp")
    new = _mk(root / "new.tmp", mtime=time.time())
    res = clean_target(_target(), 7, dry_run=False)
    assert res.deleted == 1 and res.skipped_age == 1
    assert not old.exists() and new.exists()


def test_dry_run_deletes_nothing_and_matches_real_run(root):
    _mk(root / "a" / "1.tmp", "abc")
    _mk(root / "b" / "2.tmp", "abcdef")
    dry = clean_target(_target(), 7, dry_run=True)
    assert (root / "a" / "1.tmp").exists()
    real = clean_target(_target(), 7, dry_run=False)
    assert (dry.deleted, dry.bytes_freed) == (real.deleted, real.bytes_freed)


def test_junction_is_not_followed(root, tmp_path):
    outside = tmp_path / "outside_precious"
    precious = _mk(outside / "keep.txt")
    link = root / "link_to_outside"
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(outside)], capture_output=True, text=True
    )
    if proc.returncode != 0:
        pytest.skip(f"cannot create junction: {proc.stderr}")
    _mk(root / "inside.tmp")

    res = clean_target(_target(), 7, dry_run=False)

    assert precious.exists(), "file behind junction must survive"
    assert res.skipped_links == 1
    assert not (root / "inside.tmp").exists()


def test_exclude_patterns(root):
    _mk(root / "hnsw_repro_1" / "f.bin")
    _mk(root / "plain" / "g.bin")
    res = clean_target(_target(), 7, dry_run=False, excludes=["hnsw_repro_*"])
    assert (root / "hnsw_repro_1" / "f.bin").exists()
    assert not (root / "plain" / "g.bin").exists()
    assert res.skipped_excluded == 1


def test_default_exclude_protects_claude_dir(root):
    keep = _mk(root / "claude" / "session" / "scratch.txt")
    clean_target(_target(), 7, dry_run=False)
    assert keep.exists()


def test_is_excluded_matching():
    assert is_excluded("a\\Cache\\x", ["cache"])
    assert is_excluded("a\\b\\c.log", ["*.log"])
    assert is_excluded("sub\\deep\\f", ["sub\\deep"])
    assert not is_excluded("a\\b", ["c"])


def test_quarantine_and_restore(root, tmp_path):
    f = _mk(root / "d" / "f.tmp", "hello")
    q = Quarantine(base=tmp_path / "q", run_id="r1")
    res = clean_target(_target(), 7, dry_run=False, quarantine=q)
    assert res.deleted == 1 and not f.exists()

    restored, problems = restore("r1", base=tmp_path / "q")
    assert restored == 1 and not problems
    assert f.read_text() == "hello"


def test_restore_never_overwrites(root, tmp_path):
    f = _mk(root / "f.tmp", "old")
    q = Quarantine(base=tmp_path / "q", run_id="r2")
    clean_target(_target(), 7, dry_run=False, quarantine=q)
    f.write_text("newer")
    restored, problems = restore("r2", base=tmp_path / "q")
    assert restored == 0 and len(problems) == 1
    assert f.read_text() == "newer"
