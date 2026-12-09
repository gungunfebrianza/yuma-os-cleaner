"""Windows + macOS support: the platform layer, the macOS pieces that can be tested anywhere, and
a smoke run of the CLI as if on macOS (tests/fake_macos.py) when the suite runs on Windows."""
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from yuma import devcache, launchd, owners, paths, platforms, targets
from yuma.notify import _OSASCRIPT
from yuma.watch import parse_hid_idle

ROOT = Path(__file__).resolve().parent.parent


def test_exactly_one_supported_os_is_detected():
    assert platforms.SUPPORTED
    assert [platforms.IS_WINDOWS, platforms.IS_MAC, platforms.IS_LINUX].count(True) == 1
    assert platforms.IS_POSIX == (platforms.IS_MAC or platforms.IS_LINUX)


def test_all_target_sets_share_names_for_shared_concepts():
    shared = {"temp", "browser_chrome", "browser_edge", "browser_firefox", "logs"}
    for registry in (targets.WINDOWS_TARGETS, targets.MAC_TARGETS, targets.LINUX_TARGETS):
        assert shared <= set(registry)
    expected = (targets.MAC_TARGETS if platforms.IS_MAC else targets.LINUX_TARGETS if platforms.IS_LINUX
                else targets.WINDOWS_TARGETS)
    assert targets.TARGET_REGISTRY is expected


def test_linux_targets_stay_in_home_or_temp():
    for t in targets.LINUX_TARGETS.values():
        for p in t.paths:
            assert p.startswith(("~/", "$TMPDIR")), p
    assert [n for n, t in targets.LINUX_TARGETS.items() if t.default_enabled] == ["temp"]
    assert targets.LINUX_TARGETS["temp"].own_only  # a shared /tmp: never other users' files


def test_linux_mounts_parse_real_disks_once(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text(
        "/dev/nvme0n1p2 / ext4 rw 0 0\n"
        "proc /proc proc rw 0 0\n"
        "/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n"
        "tmpfs /run tmpfs rw 0 0\n"
        "/dev/sdb1 /mnt/data xfs rw 0 0\n"
        "/dev/sdb1 /srv/data-bind xfs rw 0 0\n"
        "/dev/loop3 /snap/core/1 squashfs ro 0 0\n"
        "/dev/sdc1 /media/u/My\\040Disk exfat rw 0 0\n")
    assert platforms._linux_mounts(str(mounts)) == ["/", "/mnt/data", "/media/u/My Disk"]


def test_linux_tmpdir_falls_back_to_tmp(monkeypatch):
    monkeypatch.delenv("TMPDIR", raising=False)
    assert paths.linux_tmpdir() == "/tmp"
    if platforms.IS_LINUX:
        assert paths.expand_path("$TMPDIR") == "/tmp"


def test_mac_targets_never_point_at_system_folders():
    for t in targets.MAC_TARGETS.values():
        for p in t.paths:
            assert p.startswith(("~/", "$TMPDIR", "/private/tmp")), p
            assert not p.startswith(("/System", "/Library", "/usr", "/bin", "/private/var/vm"))


def test_mac_temp_target_is_the_only_one_on_by_default():
    assert [n for n, t in targets.MAC_TARGETS.items() if t.default_enabled] == ["temp"]


def test_app_dir_follows_localappdata_when_set(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert paths.app_dir() == tmp_path / "yuma"


@pytest.mark.skipif(not platforms.IS_MAC, reason="macOS default location")
def test_app_dir_default_on_mac(monkeypatch):
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert paths.app_dir() == Path.home() / "Library" / "Application Support" / "yuma"


def test_temp_roots_exist_and_are_unique():
    roots = paths.temp_roots()
    assert roots and all(os.path.isdir(r) for r in roots)
    assert len({os.path.normcase(r) for r in roots}) == len(roots)


def test_volume_of_the_temp_folder_is_a_listed_volume():
    root = paths.temp_roots()[0]
    assert platforms.volume_of(root) in platforms.volumes()


def test_cache_dirs_expand_home():
    for c in devcache.CACHES.values():
        d = c.cache_dir()
        assert "~" not in d and "%" not in d, d
    assert ("brew" in devcache.CACHES) == platforms.IS_MAC
    if platforms.IS_LINUX:
        assert devcache.CACHES["pip"].default_dir.endswith(("/.cache/pip", "/pip"))


def test_parse_lsof():
    text = "p123\ncpython3\nf4\nn/tmp/x\np456\ncSafari\n"
    assert owners.parse_lsof(text) == [(123, "python3"), (456, "Safari")]
    assert owners.parse_lsof("") == []


@pytest.mark.skipif(sys.platform == "darwin" and not shutil.which("lsof"), reason="needs lsof")
def test_owners_of_finds_this_process(tmp_path):
    f = tmp_path / "held.txt"
    f.write_text("x")
    with open(f):
        assert os.getpid() in [pid for pid, _n in owners.owners_of(str(f))]


def test_parse_hid_idle():
    out = '    |   "HIDIdleTime" = 4500000000\n    |   "HIDKeyboardModifierMappingPairs" = ()'
    assert parse_hid_idle(out) == 4.5
    assert parse_hid_idle("nothing here") is None


def test_notification_text_is_passed_as_arguments_not_script():
    script = " ".join(_OSASCRIPT)
    assert "argv" in script and "{" not in script


def test_launchd_plist(tmp_path):
    pl = launchd.build_plist(15, "/usr/bin/python3", tmp_path)
    assert pl["Label"] == launchd.LABEL
    assert pl["ProgramArguments"] == ["/usr/bin/python3", "-m", "yuma", "watch", "--once"]
    assert pl["StartInterval"] == 900 and pl["RunAtLoad"] is True
    assert plistlib.loads(plistlib.dumps(pl)) == pl


def test_require_passes_on_own_os_and_stops_on_the_other():
    platforms.require(platforms.NAME, "x")  # no exception
    other = "macOS" if platforms.IS_WINDOWS else "Windows"
    with pytest.raises(BaseException):
        platforms.require(other, "x")


# --- the test sandbox (tests/conftest.py) ---------------------------------------------------

def test_every_temp_root_is_inside_the_sandbox():
    box = os.path.normcase(os.path.realpath(os.environ[paths.SANDBOX_ENV]))
    roots = paths.temp_roots()
    assert roots
    for r in roots:
        assert os.path.normcase(os.path.realpath(r)).startswith(box + os.sep), r
    for pattern in targets.TARGET_REGISTRY["temp"].paths:
        expanded = os.path.normcase(os.path.realpath(os.path.expandvars(pattern)))
        assert expanded.startswith(box + os.sep), pattern


def test_check_sandbox_refuses_outside_paths(tmp_path):
    paths.check_sandbox(str(tmp_path))  # inside: fine
    with pytest.raises(paths.OutsideSandbox):
        paths.check_sandbox(str(ROOT))
    with pytest.raises(paths.OutsideSandbox):
        paths.check_sandbox(str(tmp_path) + "/../../../..")


def test_clean_target_refuses_a_root_outside_the_sandbox(monkeypatch, tmp_path):
    from yuma.cleaner import clean_target
    from yuma.targets import Target

    # Point the sandbox at an empty subfolder so a real folder of this test counts as "outside",
    # and dry-run so nothing could be removed even if the guard failed.
    inner = tmp_path / "inner"
    inner.mkdir()
    outside = tmp_path / "outside"
    (outside / "x.txt").parent.mkdir()
    (outside / "x.txt").write_text("keep")
    monkeypatch.setenv(paths.SANDBOX_ENV, str(inner))
    with pytest.raises(paths.OutsideSandbox):
        clean_target(Target("t", [str(outside)], "t", literal=True), min_age_days=0, dry_run=True)
    assert (outside / "x.txt").exists()


def test_no_sandbox_means_no_guard(monkeypatch):
    monkeypatch.delenv(paths.SANDBOX_ENV)
    paths.check_sandbox(str(ROOT))  # normal use: no effect


# --- the CLI as if on macOS (only meaningful when the suite runs on Windows) ------------------

def _fake_mac(tmp_path, *args):
    env = dict(os.environ, TMPDIR=str(tmp_path / "tmp"), LOCALAPPDATA=str(tmp_path / "state"))
    return subprocess.run([sys.executable, str(ROOT / "tests" / "fake_macos.py"), *args], capture_output=True,
                          text=True, errors="replace", env=env, cwd=tmp_path, timeout=300)


@pytest.mark.skipif(not platforms.IS_WINDOWS, reason="simulates macOS from Windows")
def test_fake_mac_clean_and_restore(tmp_path):
    (tmp_path / "tmp").mkdir()
    old = tmp_path / "tmp" / "old.log"
    old.write_text("x" * 100)
    os.utime(old, (1_700_000_000, 1_700_000_000))
    r = _fake_mac(tmp_path, "clean", "--execute", "--quarantine", "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not old.exists()
    assert (tmp_path / "state" / "yuma" / "quarantine").is_dir()


@pytest.mark.skipif(not platforms.IS_WINDOWS, reason="simulates macOS from Windows")
@pytest.mark.parametrize("cmd", ["optimize", "hibernate", "pagefile", "relocate", "startup list"])
def test_fake_mac_windows_only_commands_stop_cleanly(tmp_path, cmd):
    (tmp_path / "tmp").mkdir()
    r = _fake_mac(tmp_path, *cmd.split())
    assert r.returncode == 1
    assert "Windows-only" in r.stdout and "Traceback" not in r.stderr


@pytest.mark.skipif(not platforms.IS_WINDOWS, reason="simulates macOS from Windows")
def test_fake_mac_read_only_commands_run(tmp_path):
    (tmp_path / "tmp").mkdir()
    for cmd in (["status"], ["rescue"], ["stale"], ["scratch"], ["caches"], ["health"], ["snapshot"],
                ["watch", "--once", "--dry-run"]):
        r = _fake_mac(tmp_path, *cmd)
        assert r.returncode == 0, f"{cmd}: {r.stdout}\n{r.stderr}"
    r = _fake_mac(tmp_path, "--help")
    assert "hibernate" not in r.stdout and "relocate" not in r.stdout and "scan" in r.stdout
