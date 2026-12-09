"""Tests for prune, locked-file report, scan/clean gap, parallel delete, and the confirm prompt.
All run in isolated temp dirs; nothing touches real user data."""
import os
import re
import stat
import time
from pathlib import Path

import pytest
from fsutil import held, make_dir_link
from typer.testing import CliRunner

from yuma import cleaner
from yuma.cleaner import Matcher, clean_target, is_excluded
from yuma.cli import app
from yuma.targets import TARGET_REGISTRY, Target

OLD = time.time() - 30 * 86400


def _mk(path: Path, content: str = "x", mtime: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    os.utime(path, (mtime, mtime))
    return path


def _old_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.utime(path, (OLD, OLD))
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


# ---- prune empty dirs -------------------------------------------------------

def _age_dirs_after(root: Path):
    """Directories get their mtime bumped by file creation, so age them explicitly."""
    for dirpath, _dirs, _files in os.walk(root, topdown=False):
        if Path(dirpath) != root:
            os.utime(dirpath, (OLD, OLD))


def test_prune_removes_emptied_dirs_but_not_root(root):
    _mk(root / "a" / "b" / "f.tmp")
    _age_dirs_after(root)
    res = clean_target(_target(), 7, dry_run=False)
    assert res.pruned_dirs == 2
    assert not (root / "a").exists()
    assert root.exists()


def test_prune_keeps_dirs_that_still_have_content(root):
    _mk(root / "keepme" / "new.tmp", mtime=time.time())
    _mk(root / "keepme" / "old.tmp")
    _age_dirs_after(root)
    res = clean_target(_target(), 7, dry_run=False)
    assert (root / "keepme" / "new.tmp").exists()
    assert res.pruned_dirs == 0


def test_prune_keeps_dir_with_excluded_content(root):
    _mk(root / "outer" / "protected" / "p.bin")
    _mk(root / "outer" / "gone.bin")
    _age_dirs_after(root)
    clean_target(_target(), 7, dry_run=False, excludes=["protected"])
    assert (root / "outer" / "protected" / "p.bin").exists()


def test_prune_skips_recently_modified_empty_dirs(root):
    fresh = root / "fresh_empty"
    fresh.mkdir()  # mtime = now: an app may be about to use it
    _mk(root / "x.tmp")
    res = clean_target(_target(), 7, dry_run=False)
    assert fresh.exists() and res.pruned_dirs == 0


def test_no_prune_flag_and_dry_run_leave_dirs(root):
    _mk(root / "a" / "f.tmp")
    _age_dirs_after(root)
    clean_target(_target(), 7, dry_run=True)
    assert (root / "a" / "f.tmp").exists()
    res = clean_target(_target(), 7, dry_run=False, prune_empty=False)
    assert (root / "a").exists() and res.pruned_dirs == 0


def test_prune_also_after_quarantine(root, tmp_path):
    from yuma.quarantine import Quarantine
    _mk(root / "a" / "f.tmp")
    _age_dirs_after(root)
    q = Quarantine(base=tmp_path / "q", run_id="rp")
    res = clean_target(_target(), 7, dry_run=False, quarantine=q)
    assert res.deleted == 1 and not (root / "a").exists()


# ---- locked / read-only files ----------------------------------------------

def test_locked_file_reported_with_name_and_reason(root):
    locked = _mk(root / "locked.dat", "y" * 100)
    _mk(root / "free.dat", "z")
    with held(locked):
        res = clean_target(_target(), 7, dry_run=False, workers=1)
    assert locked.exists()
    assert res.skipped_locked == 1 and res.locked_bytes == 100
    assert res.locked_top[0]["path"] == str(locked)
    assert res.locked_top[0]["size"] == 100
    assert res.locked_top[0]["reason"]
    assert res.deleted == 1


def test_locked_top_keeps_only_biggest(root, monkeypatch):
    monkeypatch.setattr(cleaner, "LOCKED_KEEP", 2)
    files = [_mk(root / f"f{i}.dat", "a" * (10 * (i + 1))) for i in range(4)]
    with held(*files):
        res = clean_target(_target(), 7, dry_run=False, workers=1)
    assert res.skipped_locked == 4
    assert [i["size"] for i in res.locked_top] == [40, 30]


def test_read_only_file_is_deleted_not_reported_locked(root):
    ro = _mk(root / "ro.txt", "data")
    os.chmod(ro, stat.S_IREAD)
    res = clean_target(_target(), 7, dry_run=False)
    assert not ro.exists()
    assert res.deleted == 1 and res.skipped_locked == 0


# ---- scan vs clean gap ------------------------------------------------------

def test_gap_accounts_for_every_byte(root):
    locked = _mk(root / "locked.dat", "y" * 50)
    _mk(root / "ok.dat", "z" * 30)
    scan = clean_target(_target(), 7, dry_run=True)
    with held(locked):
        real = clean_target(_target(), 7, dry_run=False, workers=1)
    assert scan.bytes_expected == real.bytes_expected == 80
    assert real.bytes_freed == 30
    assert real.gap_bytes == 50 == real.locked_bytes + real.vanished_bytes + real.error_bytes


def test_vanished_file_counted_separately(root, monkeypatch):
    gone = _mk(root / "gone.dat", "g" * 7)
    _mk(root / "here.dat", "h" * 3)
    real_delete = cleaner._delete_file

    def flaky(path, **kw):
        if os.path.basename(str(path)) == gone.name:  # POSIX passes the name relative to dir_fd
            real_delete(path, **kw)  # someone else deleted it first
            raise FileNotFoundError(path)
        return real_delete(path, **kw)

    monkeypatch.setattr(cleaner, "_delete_file", flaky)
    res = clean_target(_target(), 7, dry_run=False, workers=1)
    assert res.vanished == 1 and res.vanished_bytes == 7
    assert res.deleted == 1 and res.errors == []
    assert res.gap_bytes == 7


def test_other_errors_go_to_errors_with_bytes(root, monkeypatch):
    bad = _mk(root / "bad.dat", "b" * 9)

    def boom(path, **kw):
        raise OSError(22, "weird failure")

    monkeypatch.setattr(cleaner, "_delete_file", boom)
    res = clean_target(_target(), 7, dry_run=False, workers=1)
    assert len(res.errors) == 1 and str(bad) in res.errors[0]
    assert res.error_bytes == 9 and res.gap_bytes == 9


# ---- speed features ---------------------------------------------------------

def test_parallel_matches_serial(threaded, root, tmp_path):
    for i in range(50):
        _mk(root / f"d{i % 5}" / f"f{i}.tmp", "x" * (i + 1))
    dry = clean_target(_target(), 7, dry_run=True)
    real = clean_target(_target(), 7, dry_run=False, workers=8)
    assert (real.deleted, real.bytes_freed) == (dry.deleted, dry.bytes_freed) == (50, sum(range(1, 51)))
    assert not any(p.is_file() for p in root.rglob("*"))


def test_chunked_flush_handles_more_files_than_one_chunk(threaded, root, monkeypatch):
    monkeypatch.setattr(cleaner, "CHUNK", 7)
    for i in range(30):
        _mk(root / f"f{i}.tmp")
    res = clean_target(_target(), 7, dry_run=False, workers=4)
    assert res.deleted == 30


def test_progress_callback_fires(root, monkeypatch):
    monkeypatch.setattr(cleaner, "PROGRESS_EVERY", 5)
    for i in range(12):
        _mk(root / f"f{i}.tmp")
    seen = []
    clean_target(_target(), 7, dry_run=True, progress=lambda r: seen.append(r.scanned))
    assert seen and max(seen) >= 10


def test_matcher_agrees_with_is_excluded():
    pats = ["cache", "*.log", "sub\\deep"]
    m = Matcher(pats)
    assert m.match("a\\cache", "cache") and is_excluded("a\\cache\\x.bin", pats)
    assert m.match("x.LOG", "x.LOG")
    assert m.match("sub\\deep", "deep") and is_excluded("sub\\deep\\f", pats)
    assert not m.match("other\\file", "file") and not is_excluded("other\\file", pats)


# ---- CLI confirmation prompt ------------------------------------------------

@pytest.fixture
def cli_env(root, monkeypatch):
    monkeypatch.setitem(TARGET_REGISTRY, "temp", Target(
        name="temp", paths=["$YUMA_TEST_ROOT"], description="test"))
    return root


def test_confirm_prompt_shows_numbers_and_abort_keeps_files(cli_env):
    _mk(cli_env / "a.tmp", "12345")
    _mk(cli_env / "b.tmp", "123")
    result = CliRunner().invoke(app, ["clean", "--execute", "--target", "temp"], input="n\n")
    assert "2 files" in result.output
    assert "8.0 B" in result.output
    assert str(cli_env) in result.output.replace("\n", "")  # rich wraps long paths at 80 cols
    assert "Aborted" in result.output
    assert (cli_env / "a.tmp").exists() and (cli_env / "b.tmp").exists()


def test_confirm_yes_deletes_and_reports_gap_and_locked(cli_env):
    _mk(cli_env / "gone.tmp", "1")
    locked = _mk(cli_env / "held.tmp", "22")
    with held(locked):
        result = CliRunner().invoke(app, ["clean", "--execute", "--target", "temp", "--workers", "1"], input="y\n")
    assert not (cli_env / "gone.tmp").exists()
    assert locked.exists()
    assert "held.tmp" in re.sub(r"[\s│]", "", result.output)  # the table folds long paths
    assert "locked" in result.output.lower()


def test_yes_flag_skips_prompt_and_nothing_to_clean_exits_quietly(cli_env):
    result = CliRunner().invoke(app, ["clean", "--execute", "--target", "temp"])
    assert "Nothing to clean" in result.output
    assert result.exit_code == 0


# ---- threaded walk ----------------------------------------------------------

@pytest.fixture
def threaded(monkeypatch):
    """Run the threaded walk even where yuma defaults to one thread (macOS, Linux)."""
    monkeypatch.setenv("YUMA_IO_THREADS", "8")


def _tree(root: Path, dirs=12, files=8):
    for d in range(dirs):
        for f in range(files):
            _mk(root / f"d{d}" / f"s{f % 3}" / f"f{f}.tmp", "x" * (d + f + 1))


def test_threaded_walk_finds_same_files_as_serial(threaded, root):
    _tree(root)
    def collect(threads):
        dirs = []
        ws = cleaner._WalkStats()
        files = sorted(p for p, _r, _s in cleaner._walk(str(root), Matcher(["s2"]), ws, dirs, threads))
        return files, sorted(d[0] for d in dirs), ws.skipped_excluded
    assert collect(1) == collect(8)
    assert len(collect(8)[0]) > 0


def test_threaded_walk_skips_junction(threaded, root, tmp_path):
    outside = tmp_path / "outside"
    keep = _mk(outside / "keep.txt")
    if not make_dir_link(root / "lnk", outside):
        pytest.skip("cannot create a directory link")
    _mk(root / "in.tmp")
    res = clean_target(_target(), 7, dry_run=False, walk_threads=8)
    assert keep.exists() and res.skipped_links == 1


def test_threaded_clean_matches_serial_clean(threaded, root):
    _tree(root)
    a = clean_target(_target(), 7, dry_run=True, walk_threads=1)
    b = clean_target(_target(), 7, dry_run=True, walk_threads=8)
    assert (a.deleted, a.bytes_freed, a.scanned) == (b.deleted, b.bytes_freed, b.scanned)


def test_abandoned_threaded_walk_does_not_hang(threaded, root):
    _tree(root, dirs=30, files=30)
    gen = cleaner._walk(str(root), Matcher([]), cleaner._WalkStats(), [], 8)
    next(gen)
    gen.close()  # workers must notice stop and exit; test finishing proves no deadlock
