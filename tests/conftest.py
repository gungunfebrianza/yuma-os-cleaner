"""Every test runs in a sandbox. yuma's commands delete files in "the temp folder", and which
variable names that folder differs per OS (TEMP/TMP plus %WINDIR%\\Temp on Windows, TMPDIR on
macOS). A fixture that redirects only some of them would point a destructive test at the real
temp folder; on 2026-11-20 that deleted 33 GB from a developer's real %TEMP%. So:

  * TEMP, TMP, TMPDIR and LOCALAPPDATA point into the test's own folder before anything else;
  * the machine-wide temp folder (%WINDIR%\\Temp) is never a root;
  * YUMA_TEST_SANDBOX is set to pytest's base temp, and yuma refuses to walk, delete or run a
    cache tool outside it (yuma.paths.check_sandbox): a missed redirect fails, it never cleans.

YUMA_FAKE_MACOS=1 runs the suite as if on macOS (from Windows), see fake_macos.py.
"""
import dataclasses
import os
import tempfile

import pytest

if os.environ.get("YUMA_FAKE_MACOS"):
    os.environ["TMPDIR"] = tempfile.mkdtemp(prefix="yuma-fake-tmpdir-")  # never the real temp, even at import
    import fake_macos

    fake_macos.activate()

SYSTEM_TEMP_FREE = {"temp": {"Windows": ["%TEMP%", "%TMP%"], "macOS": ["$TMPDIR"], "Linux": ["$TMPDIR"]}}


@pytest.fixture(autouse=True)
def _sandbox(tmp_path_factory, monkeypatch):
    from yuma import paths, targets

    work = tmp_path_factory.mktemp("sandbox")
    temp = work / "temp"
    temp.mkdir()
    for var in ("TEMP", "TMP", "TMPDIR"):
        monkeypatch.setenv(var, str(temp))
    monkeypatch.setenv("LOCALAPPDATA", str(work / "localappdata"))
    monkeypatch.setenv(paths.SANDBOX_ENV, str(tmp_path_factory.getbasetemp()))
    monkeypatch.setattr(paths, "_system_temp", lambda: None)
    for registry, os_name in ((targets.WINDOWS_TARGETS, "Windows"), (targets.MAC_TARGETS, "macOS"),
                              (targets.LINUX_TARGETS, "Linux")):
        monkeypatch.setitem(registry, "temp", dataclasses.replace(registry["temp"],
                                                                  paths=SYSTEM_TEMP_FREE["temp"][os_name]))
    # Report-only stores (downloaded models, Gradle, Cargo...) are measured by `caches` and `status`:
    # point them into the sandbox too, or a test walks the real 25 GB Hugging Face folder.
    from yuma import devcache

    for stores in (devcache.ML_STORES, devcache.DEV_STORES):
        for name, c in list(stores.items()):
            monkeypatch.setitem(stores, name, dataclasses.replace(c, default_dir=str(work / "stores" / name),
                                                                  env=None, alt_dirs=()))
    yield
