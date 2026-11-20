"""Tests for `yuma hibernate` and the watch suggestion. powercfg, UAC and the registry are faked;
nothing changes the real hibernation setting."""
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from yuma import hibernate
from yuma.cli import app
from yuma.hibernate import FAST_STARTUP_KEY, POWER_KEY, HiberStatus

GB = 1024**3
RAM = 32 * GB


def _reg(values: dict):
    return lambda key, name: values.get((key, name))


def test_status_reads_size_from_directory_entry_and_type_from_registry(tmp_path):
    f = tmp_path / "hiberfil.sys"
    f.write_bytes(b"x" * 4096)
    st = hibernate.status(str(f), ram_bytes=RAM, reg=_reg({(POWER_KEY, "HibernateEnabled"): 1,
                                                            (POWER_KEY, "HiberFileType"): 1,
                                                            (FAST_STARTUP_KEY, "HiberbootEnabled"): 1}))
    assert (st.enabled, st.file_type, st.fast_startup, st.bytes) == (True, "reduced", True, 4096)


def test_status_infers_type_from_size_when_registry_value_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(hibernate, "file_size", lambda path: 13 * GB)  # ~40% of 32 GB
    st = hibernate.status(str(tmp_path / "hiberfil.sys"), ram_bytes=RAM,
                          reg=_reg({(POWER_KEY, "HibernateEnabled"): 1}))
    assert st.file_type == "full" and st.fast_startup  # HiberbootEnabled missing: Windows default is on
    assert st.estimate("reduced") == int(RAM * 0.2) and st.estimate("off") == 0 and st.estimate("full") == 13 * GB


def test_status_off_means_no_fast_startup(tmp_path):
    st = hibernate.status(str(tmp_path / "hiberfil.sys"), ram_bytes=RAM,
                          reg=_reg({(POWER_KEY, "HibernateEnabled"): 0, (FAST_STARTUP_KEY, "HiberbootEnabled"): 1}))
    assert (st.enabled, st.file_type, st.fast_startup, st.bytes) == (False, "off", False, 0)


def _proc(rc=0, out="", err=""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def test_apply_elevated_runs_powercfg_in_order_and_stops_on_failure():
    calls = []
    ok, _ = hibernate.apply("reduced", admin=True, run=lambda a, **k: calls.append(a) or _proc())
    assert ok and calls == [["powercfg", "/hibernate", "on"], ["powercfg", "/hibernate", "/type", "reduced"]]
    calls.clear()
    ok, detail = hibernate.apply("reduced", admin=True,
                                 run=lambda a, **k: calls.append(a) or _proc(1, "Access denied."))
    assert not ok and len(calls) == 1 and "Access denied." in detail


def test_apply_unelevated_goes_through_one_uac_prompt():
    calls = []
    ok, _ = hibernate.apply("off", admin=False, run=lambda a, **k: calls.append(a) or _proc())
    assert ok and len(calls) == 1 and calls[0][0] == "powershell"
    assert "-Verb RunAs" in calls[0][-1] and "powercfg /hibernate off" in calls[0][-1]
    ok, detail = hibernate.apply("off", admin=False, run=lambda a, **k: _proc(
        1, err="Start-Process : This command cannot be run due to the error: The operation was canceled by the user."))
    assert not ok and detail == "UAC prompt declined"


def test_apply_timeout_is_reported():
    def boom(a, **k):
        raise subprocess.TimeoutExpired(a, 1)
    ok, detail = hibernate.apply("off", admin=True, run=boom)
    assert not ok and "timed out" in detail


def _fake(monkeypatch, before: HiberStatus, after: HiberStatus, ok=True):
    states = iter([before, after])
    applied = []
    monkeypatch.setattr(hibernate, "status", lambda *a, **k: next(states))
    monkeypatch.setattr(hibernate, "apply", lambda mode, admin: applied.append(mode) or (ok, "x" if ok else "denied"))
    monkeypatch.setattr("yuma.cli.is_admin", lambda: True)
    return applied


ON = HiberStatus(True, "full", True, r"C:\hiberfil.sys", 13 * GB, RAM)
OFF = HiberStatus(False, "off", False, r"C:\hiberfil.sys", 0, RAM)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only command")
def test_cli_status_lists_choices_without_changing_anything(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    applied = _fake(monkeypatch, ON, ON)
    res = CliRunner().invoke(app, ["hibernate"])
    assert res.exit_code == 0 and not applied
    assert "reduced" in res.output and "Fast Startup" in res.output


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only command")
def test_cli_off_confirms_then_reports_freed_and_undo(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    applied = _fake(monkeypatch, ON, OFF)
    res = CliRunner().invoke(app, ["hibernate", "off"], input="n\n")
    assert "Aborted" in res.output and not applied
    applied = _fake(monkeypatch, ON, OFF)
    res = CliRunner().invoke(app, ["hibernate", "off", "--yes"])
    assert res.exit_code == 0 and applied == ["off"]
    assert "freed 13.0 GB" in res.output and "yuma hibernate full" in res.output


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only command")
def test_cli_already_in_mode_and_failure(monkeypatch, tmp_path):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    applied = _fake(monkeypatch, OFF, OFF)
    res = CliRunner().invoke(app, ["hibernate", "off", "--yes"])
    assert "Already off" in res.output and not applied
    _fake(monkeypatch, ON, ON, ok=False)
    res = CliRunner().invoke(app, ["hibernate", "reduced", "--yes"])
    assert res.exit_code == 1 and "denied" in res.output
    res = CliRunner().invoke(app, ["hibernate", "nuke"])
    assert res.exit_code == 1


# ---- watch ----

from yuma.policy import Policy  # noqa: E402
from yuma.store import Store  # noqa: E402
from yuma.watch import tick  # noqa: E402


def _tick(tmp_path, pol, store=None, **kw):
    (tmp_path / "temp").mkdir(exist_ok=True)
    kw.setdefault("procs_fn", lambda: [])
    kw.setdefault("idle_fn", lambda: 10_000)
    kw.setdefault("quarantine_base", tmp_path / "q")
    store = store or Store(tmp_path / "x.db")
    return tick(pol, store, roots=[str(tmp_path / "temp")], **kw), store


LOW = Policy(low_disk_gb=10**9, scratch_mode="observe", caches_mode="observe")


def test_watch_suggests_hibernation_on_low_disk_once_per_cooldown(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    toasts = []
    rep, store = _tick(tmp_path, LOW, hiber_fn=lambda: ON, notify=lambda t, b: "hiberfil" in b and toasts.append(b))
    assert rep.trigger == "emergency"
    assert any("hiberfil.sys holds 13.0 GB" in m for m in rep.extras)
    assert len(toasts) == 1 and "yuma hibernate reduced" in toasts[0]
    rep, _ = _tick(tmp_path, LOW, store=store, force=True, hiber_fn=lambda: ON,
                   notify=lambda t, b: "hiberfil" in b and toasts.append(b), now=time.time() + 60)
    assert len(toasts) == 1 and not any("hiberfil" in m for m in rep.extras)


def test_watch_hibernation_quiet_when_disk_ok_off_disabled_or_not_passed(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    for pol, fn in [(Policy(low_disk_gb=0, scratch_mode="observe", caches_mode="observe"), lambda: ON),
                    (LOW, lambda: OFF),
                    (Policy(low_disk_gb=10**9, scratch_mode="observe", caches_mode="observe",
                            hibernate_alerts=False), lambda: ON),
                    (LOW, None)]:
        rep, _ = _tick(tmp_path, pol, store=Store(tmp_path / f"{id(pol)}.db"), hiber_fn=fn)
        assert not any("hiberfil" in m for m in rep.extras)
