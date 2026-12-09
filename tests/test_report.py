"""Tests for the report side: run history, analysis walk, health, quarantine health, lock owners, HTML."""
import json
import os
import shutil
import sys
import time

import pytest
from fsutil import make_dir_link
from typer.testing import CliRunner

from yuma.analyze import analyze
from yuma.cleaner import clean_target
from yuma.health import compute_health
from yuma.owners import owners_of
from yuma.policy import Policy
from yuma.quarantine import Quarantine, quarantine_health, restore
from yuma.report import collect_report, per_day_flow, render_report
from yuma.runlog import record_clean
from yuma.snapshot import FamilyStat, Snapshot
from yuma.store import Store
from yuma.targets import Target

DAY = 86400
MB = 1024**2
GB = 1024**3


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))


def make_file(path, size=10, age_days=0.0):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    t = time.time() - age_days * DAY
    os.utime(path, (t, t))
    return path


def snap(ts, bytes_, entries=1, full=True, free=50 * GB, fam="webscout-#"):
    s = Snapshot(ts=ts, full=full, free_bytes=free, disk_bytes=100 * GB)
    s.families[fam] = FamilyStat(fam, entries=entries, files=entries, bytes=bytes_, oldest=ts, newest=ts, sample=fam)
    return s


def test_store_runs_roundtrip_and_hides_dry_runs(tmp_path):
    st = Store(tmp_path / "x.db")
    st.add_run(source="clean", target="t", dry_run=False, bytes_freed=5, locked_top=[{"path": "p", "size": 1, "reason": "r"}])
    st.add_run(source="scan", target="t", dry_run=True, bytes_freed=9)
    real = st.runs()
    assert len(real) == 1 and real[0]["bytes_freed"] == 5 and real[0]["locked_top"][0]["path"] == "p"
    assert len(st.runs(include_dry=True)) == 2
    with pytest.raises(ValueError):
        st.add_run(bogus=1)


def test_clean_target_times_itself_and_record_clean(tmp_path):
    root = tmp_path / "t"
    make_file(root / "a" / "f.bin", 100, age_days=30)
    res = clean_target(Target("t", [str(root)], ""), min_age_days=7, dry_run=False)
    assert res.duration_s > 0 and res.deleted == 1
    st = Store(tmp_path / "x.db")
    record_clean(st, res, workers=8, source="clean", dry_run=False)
    r = st.runs()[0]
    assert r["files"] == 1 and r["bytes_freed"] == 100 and r["workers"] == 8 and r["duration_s"] > 0


def test_analyze_age_buckets_tree_and_excluded(tmp_path):
    root = tmp_path / "tmp"
    make_file(root / "webscout-1" / "a.bin", 1000, age_days=0.2)
    make_file(root / "webscout-2" / "sub" / "b.bin", 2000, age_days=3)
    make_file(root / "webscout-2" / "c.bin", 500, age_days=20)
    make_file(root / "old.tmp", 300, age_days=400)
    make_file(root / "claude" / "session" / "live.bin", 9000, age_days=1)  # default exclude
    a = analyze([str(root)])
    by = {b.label: b for b in a.ages}
    assert by["< 1 day"].bytes == 1000 and by["1-7 days"].bytes == 2000
    assert by["7-30 days"].bytes == 500 and by["1 year+"].bytes == 300
    assert a.total_bytes == 3800, "excluded folder must not count as cleanable"
    assert a.bytes_older_than(7) == 800 and a.bytes_older_than(1) == 2800
    assert [e.name for e in a.excluded] == ["claude"] and a.excluded[0].bytes == 9000
    fams = {n["name"]: n for n in a.tree["children"]}
    assert fams["webscout-#"]["bytes"] == 3500
    big = next(k for k in fams["webscout-#"]["children"] if k["name"] == "webscout-2")
    assert {c["name"] for c in big["children"]} == {"sub", "(files in folder)"}


def test_analyze_skips_junction(tmp_path):
    root = tmp_path / "tmp"
    outside = tmp_path / "outside"
    make_file(outside / "keep.bin", 5000, age_days=50)
    root.mkdir()
    if not make_dir_link(root / "link", outside):
        pytest.skip("cannot create a directory link")
    a = analyze([str(root)])
    assert a.total_bytes == 0 and a.links_skipped == 1


@pytest.mark.skipif(sys.platform == "darwin" and not shutil.which("lsof"), reason="needs lsof")
def test_owners_of_finds_this_process(tmp_path):
    f = tmp_path / "held.txt"
    with open(f, "w") as fh:
        fh.write("x")
        fh.flush()
        assert os.getpid() in [pid for pid, _n in owners_of(str(f))]
    assert owners_of(str(f)) == []
    assert owners_of(str(tmp_path / "missing.txt")) == []


def test_quarantine_health_counts_restores_and_days_left(tmp_path):
    base = tmp_path / "q"
    f1 = make_file(tmp_path / "src" / "a.bin", 100)
    f2 = make_file(tmp_path / "src" / "b.bin", 200)
    q = Quarantine(base, run_id="20260101-000000")
    q.stash("t", str(f1), 100)
    q.stash("t", str(f2), 200)
    h = quarantine_health(keep_days=14, base=base)
    assert h["bytes"] >= 300 and len(h["runs"]) == 1 and h["restore_rate"] == 0
    assert h["runs"][0]["restored"] == 0 and h["next_purge_days"] <= 14
    restore("20260101-000000", base)
    h = quarantine_health(keep_days=14, base=base)
    assert h["runs"][0]["restored"] == 2 and h["restore_rate"] == 1.0
    assert quarantine_health(14, tmp_path / "none")["runs"] == []


def test_health_score_parts():
    now = time.time()
    pol = Policy(temp_gb=5, low_disk_gb=10)
    clean = compute_health(pol, [snap(now - 7200, 100 * MB), snap(now, 100 * MB)], 0, [], now)
    assert clean.score >= 95 and clean.grade == "good"
    bad_snaps = [snap(now - 2 * DAY, 1 * GB), snap(now - DAY, 4 * GB), snap(now, 6 * GB, free=12 * GB)]
    runs = [{"dry_run": False, "bytes_expected": 100, "locked_bytes": 60}]
    bad = compute_health(pol, bad_snaps, 3, runs, now)
    assert bad.score < 40 and bad.grade == "poor"
    names = {p.name: p for p in bad.parts}
    assert names["orphans"].penalty == 15 and names["temp size"].penalty == 25
    assert sum(p.max_penalty for p in bad.parts) == 100


def test_per_day_flow_counts_growth_and_ignores_cleaning():
    t0 = time.time() - 2 * DAY
    snaps = [snap(t0, 1 * GB, entries=10), snap(t0 + 3600, 3 * GB, entries=50), snap(t0 + 7200, 1 * GB, entries=5)]
    runs = [{"dry_run": False, "ts": t0 + 7000, "bytes_freed": 2 * GB},
            {"dry_run": True, "ts": t0 + 7000, "bytes_freed": 99 * GB}]
    pts = per_day_flow(snaps, runs)
    assert sum(p.leaked for p in pts) == 2 * GB, "shrinking step is cleaning, not negative leak"
    assert sum(p.freed for p in pts) == 2 * GB, "dry-run freed must not count"
    assert sum(p.new_entries for p in pts) == 40


def test_report_renders_all_sections_and_escapes(tmp_path):
    now = time.time()
    root = tmp_path / "tmp"
    make_file(root / "x&y-1" / "a.bin", 4000, age_days=10)
    make_file(root / "claude" / "x.bin", 100)
    st = Store(tmp_path / "x.db")
    for i in range(6):
        st.add_snapshot(snap(now - (6 - i) * 3600, (i + 1) * 100 * MB, entries=i * 10, fam="x&y-#"))
    st.add_run(ts=now - 600, source="clean", target="user-temp", dry_run=False, duration_s=2.0, workers=8,
               scanned=1000, files=40, bytes_freed=50 * MB, bytes_expected=80 * MB, locked=3, locked_bytes=30 * MB,
               locked_top=[{"path": str(tmp_path / "missing" / "<b>.log"), "size": 10, "reason": "in use"}])
    st.add_run(ts=now - 300, source="watch", target="policy", dry_run=False, duration_s=1.0, workers=4,
               scanned=500, files=10, bytes_freed=5 * MB, bytes_expected=5 * MB, locked=0, locked_bytes=0)
    data = collect_report(st, Policy(), days=7, analysis=analyze([str(root)]), min_age_days=7,
                          quarantine_base=tmp_path / "q")
    page = render_report(data)
    for title in ("Health", "Who bloats me", "Growth per family", "Leaked versus freed", "treemap", "Age of files",
                  "Locked files", "Cleanup effectiveness", "Quarantine health", "Excluded and skipped"):
        assert title in page, title
    assert "x&y-#</td>" not in page, "family names must be escaped in html"
    assert "x&amp;y-#" in page and "&lt;b&gt;.log" in page
    assert '"name": "claude"' not in page, "excluded entry stays out of the treemap"
    assert "claude" in page  # but shows in the excluded audit
    json.loads(page.split("const TREE=", 1)[1].split(";\n(function", 1)[0].replace("<\\/", "</"))


def test_report_without_history_does_not_crash(tmp_path):
    st = Store(tmp_path / "x.db")
    data = collect_report(st, Policy(), days=7, analysis=None, quarantine_base=tmp_path / "q")
    page = render_report(data)
    assert "yuma report" in page and "Not measured" in page


def test_scan_json_is_pure_json_and_records_history(tmp_path, monkeypatch):
    from yuma.cli import app

    tmp = tmp_path / "tmp"
    make_file(tmp / "a" / "old.bin", 123, age_days=30)
    monkeypatch.setenv("TEMP", str(tmp))
    monkeypatch.setenv("TMP", str(tmp))
    monkeypatch.setenv("TMPDIR", str(tmp))  # the temp folder on macOS
    res = CliRunner().invoke(app, ["scan", "--target", "temp", "--json", "--min-age-days", "7"])
    assert res.exit_code == 0, res.output
    out = json.loads(res.output)
    assert out["targets"][0]["bytes"] == 123 and out["total_bytes"] == 123
    st = Store()
    assert len(st.runs(include_dry=True)) == 1 and st.runs() == []
