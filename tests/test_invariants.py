"""Static-invariant, performance-budget, and loop-closing regression tests.

These tests encode engineering invariants so fixed classes of bugs (XSS innerHTML,
untyped ctypes.windll, unbounded subprocesses, SQLite N+1 queries, TOCTOU mtime races,
overlapping watch ticks, missing CSP nonces) cannot silently return.
"""
import ast
import json
import os
import re
import threading
import time
import urllib.request
from pathlib import Path

import pytest
from typer.testing import CliRunner

from yuma import cleaner, digest, out
from yuma.cli import app
from yuma.fsio import ProcessLock, atomic_write_text
from yuma.policy import Policy
from yuma.serve import LiveState, make_server
from yuma.snapshot import FamilyStat, Snapshot
from yuma.store import Store
from yuma.targets import Target

YUMA_DIR = Path(__file__).resolve().parent.parent / "yuma"
OLD = time.time() - 30 * 86400


# ---- 1. Static code invariants across all of yuma/*.py ----

def test_no_innerhtml_anywhere_in_yuma():
    offenders = [p.name for p in sorted(YUMA_DIR.glob("*.py")) if "innerHTML" in p.read_text(encoding="utf-8")]
    assert offenders == [], f"innerHTML found in: {offenders}"


def test_no_bare_ctypes_windll_in_yuma():
    offenders = []
    for p in sorted(YUMA_DIR.glob("*.py")):
        text = p.read_text(encoding="utf-8")
        if re.search(r"ctypes\.windll\.", text):
            offenders.append(p.name)
    assert offenders == [], f"Untyped ctypes.windll.* found in: {offenders}"


def test_every_subprocess_run_specifies_timeout():
    missing = []
    for p in sorted(YUMA_DIR.glob("*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "run"
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"):
                kw_names = {kw.arg for kw in node.keywords}
                if "timeout" not in kw_names:
                    missing.append(f"{p.name}:{node.lineno}")
    assert missing == [], f"subprocess.run without timeout=: {missing}"


def test_no_inline_unclosed_store_chains():
    offenders = []
    for p in sorted(YUMA_DIR.glob("*.py")):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if "Store()." in line:
                offenders.append(f"{p.name}:{i}")
    assert offenders == [], f"Inline unclosed Store(). call(s): {offenders}"


def test_every_os_scandir_is_context_managed():
    bad = []
    for p in sorted(YUMA_DIR.glob("*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            with_vars: set[str] = set()
            direct_with_calls: set[int] = set()
            for node in ast.walk(fn):
                if isinstance(node, ast.With):
                    for item in node.items:
                        ctx = item.context_expr
                        if isinstance(ctx, ast.Name):
                            with_vars.add(ctx.id)
                        elif isinstance(ctx, ast.Call):
                            direct_with_calls.add(id(ctx))
            for node in ast.walk(fn):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "scandir"
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "os"):
                    if id(node) in direct_with_calls:
                        continue
                    # Allow `it = os.scandir(...)` followed by `with it:` in the same function.
                    assigned = False
                    for stmt in ast.walk(fn):
                        if (isinstance(stmt, ast.Assign) and stmt.value is node
                                and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                                and stmt.targets[0].id in with_vars):
                            assigned = True
                            break
                    if not assigned:
                        bad.append(f"{p.name}:{node.lineno}")
    assert bad == [], f"os.scandir() not closed via `with`: {bad}"


# ---- 2. SQLite query-count performance budget (zero N+1 + schema skip) ----

def test_store_query_budget_zero_n_plus_one_and_schema_version(tmp_path):
    db_path = tmp_path / "perf.db"
    with Store(db_path) as st:
        base = time.time() - 50 * 3600
        for i in range(50):
            fams = {f"fam-{j}": FamilyStat(f"fam-{j}", entries=j + 1, files=j + 1, bytes=(j + 1) * 100)
                    for j in range(8)}
            st.add_snapshot(Snapshot(ts=base + i * 3600, full=(i % 2 == 0), free_bytes=1000, disk_bytes=2000,
                                     families=fams))

        queries: list[str] = []
        st.db.set_trace_callback(queries.append)

        queries.clear()
        last = st.last_snapshot(full_only=True)
        assert last is not None and len(last.families) == 8
        assert len(queries) <= 2, f"last_snapshot should be O(1), ran {len(queries)} queries"

        queries.clear()
        all_snaps = st.snapshots()
        assert len(all_snaps) == 50 and all(len(s.families) == 8 for s in all_snaps)
        assert len(queries) <= 2, f"snapshots() regressed to N+1, ran {len(queries)} queries"

    # Re-opening an initialized DB must skip CREATE TABLE DDL via PRAGMA user_version
    with Store(db_path) as st2:
        assert st2.db.execute("PRAGMA user_version").fetchone()[0] >= 1


# ---- 3. CleanPlan mtime TOCTOU guard ----

def test_clean_plan_skips_file_modified_during_confirmation(tmp_path):
    root = tmp_path / "t"
    f_old = root / "old.tmp"
    f_revived = root / "revived.tmp"
    for f in (f_old, f_revived):
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(b"12345")
        os.utime(f, (OLD, OLD))

    target = Target("t", [str(root)], "", literal=True)
    plan = cleaner.CleanPlan()
    pre = cleaner.clean_target(target, 7, dry_run=True, collect_plan=plan)
    assert pre.deleted == 2

    # Simulate an app modifying f_revived while the user was reading the confirmation prompt.
    now = time.time()
    os.utime(f_revived, (now, now))

    res = cleaner.clean_target(target, 7, dry_run=False, plan=plan)
    assert not f_old.exists()
    assert f_revived.exists(), "file modified after preview must not be deleted"
    assert res.deleted == 1 and res.skipped_age == 1 and res.gap_bytes == 0


# ---- 4. Atomic writes & non-blocking ProcessLock ----

def test_atomic_write_text_leaves_no_temp_files(tmp_path):
    target = tmp_path / "state.json"
    atomic_write_text(target, '{"ok": true}')
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True}
    assert list(tmp_path.iterdir()) == [target]


def test_process_lock_blocks_overlapping_holder(tmp_path):
    lock_file = tmp_path / "watch.lock"
    l1 = ProcessLock(lock_file)
    l2 = ProcessLock(lock_file)
    assert l1.acquire() is True
    try:
        assert l2.acquire() is False
    finally:
        l1.release()
    assert l2.acquire() is True
    l2.release()


# ---- 5. Strict CSP nonce (no unsafe-inline scripts) on serve.py ----

def test_serve_csp_uses_script_nonce_without_unsafe_inline(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    state = LiveState(Policy(), roots=[str(tmp_path)], interval=1,
                      snapshot_fn=lambda *a, **k: Snapshot(ts=time.time(), full=False),
                      procs_fn=lambda: [], store_factory=lambda: Store(tmp_path / "live.db"),
                      startup_fn=lambda _st: [])
    srv = make_server(state, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        for path in ("/", "/startup", "/report"):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                csp = r.headers["Content-Security-Policy"]
                body = r.read().decode("utf-8")
            m = re.search(r"script-src\s+([^;]+)", csp)
            assert m, f"{path}: missing script-src in CSP: {csp}"
            assert "'unsafe-inline'" not in m.group(1), f"{path}: unsafe-inline in script-src"
            nm = re.search(r"'nonce-([^']+)'", m.group(1))
            assert nm, f"{path}: missing script nonce in CSP"
            assert f'nonce="{nm.group(1)}"' in body
    finally:
        state.stop.set()
        srv.shutdown()
        srv.server_close()


# ---- 6. `yuma doctor` CLI & JSON + digest HTML polish ----

def test_doctor_command_json_and_human(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "appdata"))
    monkeypatch.setattr(out, "_base", "json")
    res = CliRunner().invoke(app, ["doctor"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output.strip())
    assert data["ok"] is True and data["failed"] == 0
    names = {c["name"] for c in data["checks"]}
    assert {"policy", "kill_switch", "database", "quarantine", "sandboxes", "temp_roots", "privileges"} <= names


def test_digest_html_has_dark_mode_responsive_table_and_print_css():
    d = digest.Digest(days=7, snapshots=3, freed_bytes=1024**2, reaped_groups=0, alerts=0)
    page = digest.render_html(d)
    assert "prefers-color-scheme:dark" in page
    assert "tbl-wrap" in page and "@media print" in page
    assert "innerHTML" not in page
