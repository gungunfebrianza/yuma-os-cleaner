"""Boot timing: the logon probe, Windows boot-log ingestion, measured impact, and before/after verdicts.

Runs on the in-memory FakeBackend from test_startup and a fake clock: no real sleeping, registry or processes.
"""
import json

import pytest
from test_startup import RUN, FakeBackend

from yuma import bootperf as bp
from yuma import startup as su
from yuma.policy import Policy
from yuma.serve import LiveState, startup_view
from yuma.startup_ops import scan_with_history, toggle
from yuma.store import Store

ONEDRIVE = r"C:\Users\u\AppData\Local\Microsoft\OneDrive\OneDrive.exe"


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.setattr(su, "running_stats", lambda: {})
    monkeypatch.setattr(bp, "_last_ingest", 0.0)


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "t.db")
    yield s
    s.close()


@pytest.fixture
def be():
    b = FakeBackend()
    b.put("HKCU", RUN, "OneDrive", f'"{ONEDRIVE}" /background')
    b.put("HKCU", RUN, "Chat", r'"C:\Apps\chat.exe"')
    b.files[ONEDRIVE] = (1.0, 1)
    b.files[r"C:\Apps\chat.exe"] = (1.0, 1)
    return b


class Clock:
    """Fake time: sleep() advances it, cpu() and disk() read a script indexed by elapsed seconds."""

    def __init__(self, t0, busy_until):
        self.t, self.busy_until = t0, busy_until

    def clock(self):
        return self.t

    def sleep(self, s):
        self.t += s

    def cpu(self):
        return 90.0 if self.t < self.busy_until else 3.0

    def disk(self):
        return 0.0


# ---- settle measurement ----
def test_measure_settle_reports_when_it_went_quiet():
    c = Clock(1000.0, busy_until=1040.0)
    secs, ok = bp.measure_settle(c.clock, c.cpu, c.disk, c.sleep, start_at=1000.0)
    assert ok and 40 <= secs <= 42, "quiet from t+40, so that is the settle time, not t+55 when it was confirmed"


def test_measure_settle_busy_disk_counts_and_timeout_is_capped():
    c = Clock(0.0, busy_until=0.0)
    secs, ok = bp.measure_settle(c.clock, c.cpu, lambda: 50.0, c.sleep, start_at=0.0, cap=60)
    assert not ok and secs == 60


def test_measure_settle_busy_burst_restarts_the_quiet_window():
    c = Clock(0.0, busy_until=0.0)
    seq = iter([3, 3, 3, 90, 3] + [3] * 40)
    c.cpu = lambda: next(seq)
    secs, ok = bp.measure_settle(c.clock, c.cpu, c.disk, c.sleep, start_at=0.0)
    assert ok and secs == 5, "quiet again right after the burst at t+4"


# ---- the store ----
def test_boot_upsert_merges_nearby_sources_and_never_erases(store):
    k = store.boot_upsert(10_000, enabled=5, est_ms=3000, settle_s=40.0)
    assert store.boot_upsert(10_000 + 120, boot_ms=70_000, post_ms=33_000, enabled=9, settle_s=None) == k
    row = store.boots()[0]
    assert len(store.boots()) == 1 and row["settle_s"] == 40.0 and row["post_ms"] == 33_000
    assert row["enabled"] == 5, "the configuration as first seen is kept"
    assert store.boot_upsert(10_000 + 5000, settle_s=1.0) != k, "a boot hours later is a different boot"


# ---- Windows boot log ----
class EventBackend(FakeBackend):
    def powershell(self, script, env=None, timeout=90):
        if "Id=100" in script:
            return json.dumps([{"Ts": 100_000.0, "Boot": 60_000, "Main": 40_000, "Post": 20_000, "Apps": 7},
                               {"Ts": 90_000.0, "Boot": 0, "Main": 0, "Post": 0, "Apps": 0}])
        return super().powershell(script, env, timeout)


def test_ingest_windows_boots_stores_post_boot_time(store):
    assert bp.ingest_windows(store, EventBackend(), now=5000.0) == 1
    row = store.boots()[0]
    assert row["boot_ms"] == 60_000 and row["post_ms"] == 20_000 and row["win_apps"] == 7
    assert abs(row["boot_start"] - 99_940) < 1, "boot start is the event time minus the boot duration"
    assert bp.metric_of(row) == (20.0, "windows")
    assert bp.ingest_windows(store, EventBackend(), now=5100.0) == 0, "rate limited to once an hour"


def test_ingest_without_a_boot_log_is_quietly_empty(store, be):
    assert bp.ingest_windows(store, be, force=True) == 0 and store.boots() == []


# ---- the probe ----
def run_probe(store, be, *, now, busy_until=None, desk=1000.0, boot=900.0, procs=None):
    c = Clock(now, busy_until if busy_until is not None else now + 30)
    return bp.probe(store, be, boot_time=boot, desktop_at=desk, clock=c.clock, sleep=c.sleep, cpu=c.cpu, disk=c.disk,
                    procs_fn=lambda: procs or {})


def test_probe_records_settle_time_and_what_each_app_cost(store, be):
    procs = {ONEDRIVE.lower(): {"cpu_s": 4.0, "io_mb": 200.0, "rss_mb": 150.0, "created": 1012.0}}
    res = run_probe(store, be, now=1005.0, procs=procs)
    assert res["status"] == "settled" and res["observed"] == 1
    row = store.boots()[0]
    assert row["settled"] == 1 and row["desktop_s"] == 100.0 and row["enabled"] == 2
    assert 30 <= row["settle_s"] <= 36 and "run|user|onedrive" in row["enabled_keys"]
    m = bp.measured_by_target(store)[ONEDRIVE.lower()]
    assert m["cpu_s"] == 4.0 and m["io_mb"] == 200.0


def test_probe_started_too_late_records_no_timing(store, be):
    res = run_probe(store, be, now=1000.0 + bp.LATE_START_S + 60)
    assert res["status"] == "late" and store.boots()[0]["settle_s"] is None
    assert store.boots()[0]["desktop_s"] == 100.0 and store.boots()[0]["enabled"] == 2


def test_probe_runs_once_per_boot(store, be):
    run_probe(store, be, now=1005.0)
    again = run_probe(store, be, now=1100.0)
    assert again["status"] == "already" and len(store.boots()) == 1


def test_probe_without_a_desktop_does_nothing(store, be, monkeypatch):
    monkeypatch.setattr(bp, "desktop_start", lambda bt: None)
    c = Clock(1005.0, 1030.0)
    res = bp.probe(store, be, boot_time=900.0, clock=c.clock, sleep=c.sleep, cpu=c.cpu, disk=c.disk)
    assert res["status"] == "no-desktop"


# ---- measured impact feeds the scan ----
def test_estimate_impact_prefers_boot_log_then_measurement_then_guess():
    assert su.estimate_impact(1500, None, {"cpu_s": 0, "io_mb": 0}) == ("high", 1500)
    assert su.estimate_impact(None, None, {"cpu_s": 4.0, "io_mb": 100}) == ("high", 5000)
    assert su.estimate_impact(None, None, {"cpu_s": 1.0, "io_mb": 0})[0] == "medium"
    assert su.estimate_impact(None, None, {"cpu_s": 0.2, "io_mb": 10})[0] == "low"
    assert su.estimate_impact(None, {"rss": 1, "cpu_s": 0}, None)[0] == "low"


def test_scan_labels_where_each_impact_came_from(be, store):
    be.put("HKCU", RUN, "Third", r'"C:\Apps\third.exe"')
    be.files[r"C:\Apps\third.exe"] = (1.0, 1)
    items = {i.key: i for i in su.scan(be, measured={ONEDRIVE.lower(): {"cpu_s": 3.0, "io_mb": 0}})}
    assert items["run|user|onedrive"].impact_source == "measured" and items["run|user|onedrive"].impact_ms == 3000
    assert items["run|user|chat"].impact_source == "" and items["run|user|chat"].impact == "unknown"


def test_scan_with_history_records_the_boot_and_uses_probe_data(be, store, monkeypatch):
    monkeypatch.setattr(bp, "record_boot", lambda st, items, **k: st.boot_upsert(777_000, enabled=len(items)))
    run_probe(store, be, now=1005.0, procs={ONEDRIVE.lower(): {"cpu_s": 3.0, "io_mb": 0, "rss_mb": 1, "created": 1010.0}})
    items = {i.key: i for i in scan_with_history(store, be, track=False)}
    assert items["run|user|onedrive"].impact_source == "measured"
    scan_with_history(store, be, track=True)
    assert any(r["boot_start"] == 777_000 for r in store.boots())


# ---- before / after ----
def add_boots(store, *pairs):
    for start, secs in pairs:
        store.boot_upsert(start, settle_s=secs, settled=1)


def log_change(store, ts, key, name, enabled, action=None):
    before, after = {"enabled": not enabled}, {"enabled": enabled}
    store.startup_log_add(key=key, name=name, source="run", action=action or ("enable" if enabled else "disable"),
                          before=before, after=after, ok=True, ts=ts)


def test_effect_faster_when_median_drops_beyond_noise(store):
    add_boots(store, (1_000, 60), (10_000, 62), (20_000, 58))
    log_change(store, 30_000, "run|user|chat", "Chat", False)
    add_boots(store, (40_000, 40), (50_000, 42), (60_000, 41))
    (e,) = bp.effects(store)
    assert e["verdict"] == "faster" and e["delta_s"] == -19.0 and e["before"]["n"] == 3 and e["after"]["n"] == 3
    assert "Chat off" in bp.describe(e) and "60s -> 41s" in bp.describe(e)


def test_effect_unclear_when_difference_is_inside_normal_variation(store):
    add_boots(store, (1_000, 50), (10_000, 62), (20_000, 56))
    log_change(store, 30_000, "run|user|chat", "Chat", False)
    add_boots(store, (40_000, 53), (50_000, 60), (60_000, 55))
    (e,) = bp.effects(store)
    assert e["verdict"] == "unclear" and abs(e["delta_s"]) < e["noise_s"]


def test_effect_slower_and_waiting_and_no_baseline(store):
    log_change(store, 500, "run|user|a", "A", False)
    add_boots(store, (1_000, 40), (2_000, 41))
    assert bp.effects(store)[0]["verdict"] == "no-baseline"
    log_change(store, 3_000, "run|user|b", "B", True)
    add_boots(store, (4_000, 60))
    effs = bp.effects(store)
    assert effs[0]["verdict"] == "waiting" and effs[0]["need"] == 1, "newest first; one more boot needed"
    add_boots(store, (5_000, 61))
    assert bp.effects(store)[0]["verdict"] == "slower"


def test_effect_batches_changes_and_ignores_net_zero(store):
    add_boots(store, (1_000, 60), (2_000, 61))
    log_change(store, 10_000, "run|user|a", "A", False)
    log_change(store, 10_060, "run|user|b", "B", False)
    log_change(store, 10_120, "run|user|a", "A", True, action="undo-disable")
    add_boots(store, (11_000, 45), (12_000, 44))
    effs = bp.effects(store)
    assert len(effs) == 1 and [c["name"] for c in effs[0]["changes"]] == ["B"], "A was turned back on: net zero"


def test_effect_compares_only_boots_between_neighbouring_batches(store):
    add_boots(store, (1_000, 60), (2_000, 60))
    log_change(store, 10_000, "run|user|a", "A", False)
    add_boots(store, (11_000, 50), (12_000, 50))
    log_change(store, 20_000, "run|user|b", "B", False)
    add_boots(store, (21_000, 40), (22_000, 40))
    second, first = bp.effects(store)
    assert (first["before"]["median"], first["after"]["median"]) == (60.0, 50.0)
    assert (second["before"]["median"], second["after"]["median"]) == (50.0, 40.0)


def test_effect_dry_runs_and_failures_are_not_changes(store):
    store.startup_log_add(key="run|user|a", name="A", source="run", action="disable", before={"enabled": True},
                          after={"enabled": False}, ok=True, dry_run=True, ts=100)
    store.startup_log_add(key="run|user|a", name="A", source="run", action="disable", before={"enabled": True},
                          after=None, ok=False, ts=200)
    assert bp.effects(store) == []


def test_effect_carries_the_old_estimate_for_comparison(store, be):
    add_boots(store, (1_000, 60), (2_000, 60))
    items = su.scan(be, measured={ONEDRIVE.lower(): {"cpu_s": 3.0, "io_mb": 0}})
    log_change(store, 10_000, "run|user|onedrive", "OneDrive", False)
    add_boots(store, (11_000, 50), (12_000, 50))
    (e,) = bp.effects(store, items=items)
    assert e["estimated_s"] == 3.0 and e["delta_s"] == -10.0


def test_windows_series_wins_over_probe_when_it_covers_more_boots(store):
    store.boot_upsert(1_000, post_ms=30_000, settle_s=99.0, settled=1)
    store.boot_upsert(5_000, post_ms=31_000)
    store.boot_upsert(9_000, settle_s=10.0, settled=1)
    s = bp.summary(store)
    assert s["metric"] == "windows" and s["count"] == 2 and s["recent"]["median"] == 30.5


# ---- real changes flow into the verdicts ----
def test_effect_follows_a_real_toggle(be, store):
    add_boots(store, (1_000, 60), (2_000, 62))
    item = {i.key: i for i in su.scan(be, deep=False)}["run|user|chat"]
    assert toggle(store, be, item, False).ok
    import time
    now = time.time()
    add_boots(store, (now + 1000, 40), (now + 2000, 41))
    (e,) = bp.effects(store)
    assert e["verdict"] == "faster" and e["changes"] == [{"key": "run|user|chat", "name": "Chat", "now": "off"}]


# ---- the logon task ----
class TaskBackend(FakeBackend):
    def __init__(self):
        super().__init__()
        self.scripts: list = []

    def powershell(self, script, env=None, timeout=90):
        self.scripts.append((script, dict(env or {})))
        if "Select-Object @{n='Name'" in script:
            return json.dumps({"Name": bp.TASK_NAME, "State": "Ready"}) if len(self.scripts) > 1 else "[]"
        return ""


def test_probe_task_install_remove_status_pass_values_through_env():
    b = TaskBackend()
    assert bp.probe_task(b, "status") == "not installed"
    msg = bp.probe_task(b, "install")
    script, env = b.scripts[1]
    assert "Register-ScheduledTask" in script and "AtLogOn" in script and "-RunLevel" not in script
    assert env["YUMA_TN"] == "yuma boot probe" and env["YUMA_USER"] == "u" and "yuma startup probe run --quiet" in env["YUMA_ARGS"]
    assert "yuma boot probe" not in script, "names go through env vars, never into the command text"
    assert "installed" in msg
    assert bp.probe_task(b, "status") == "installed (Ready)"
    bp.probe_task(b, "remove")
    assert "Unregister-ScheduledTask" in b.scripts[-1][0]
    with pytest.raises(ValueError):
        bp.probe_task(b, "explode")


# ---- dashboard view ----
def test_dashboard_view_carries_boot_summary(be, tmp_path):
    s = Store(tmp_path / "live.db")
    add_boots(s, (1_000, 60), (2_000, 62))
    s.close()
    state = LiveState(Policy(), roots=[str(tmp_path)], interval=1, procs_fn=lambda: [],
                      snapshot_fn=lambda *a, **k: None, store_factory=lambda: Store(tmp_path / "live.db"),
                      startup_fn=lambda st: su.scan(be, deep=False), backend=be)
    boot = startup_view(state)["boot"]
    assert boot["count"] == 2 and boot["metric"] == "probe" and boot["recent"]["median"] == 61.0
    assert boot["effects"] == []
