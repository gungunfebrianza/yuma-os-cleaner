"""Self-diagnostics for yuma (`yuma doctor`): DB health, quarantine, sandboxes, policy, kill switch, elevation."""
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from yuma.admin import is_admin
from yuma.paths import app_dir, state_dir, temp_roots
from yuma.policy import PolicyError, is_paused, load_policy, policy_path
from yuma.quarantine import quarantine_health
from yuma.sandbox import MARKER, sandbox_base
from yuma.store import Store


@dataclass
class Check:
    name: str
    status: str  # ok | warn | bad
    detail: str

    def to_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def _hb(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def _stale_sandboxes(base: Path | None = None) -> int:
    import psutil

    base = base or sandbox_base()
    if not base.exists():
        return 0
    stale = 0
    for d in base.iterdir():
        marker = d / MARKER
        if not d.is_dir() or not marker.exists():
            continue
        try:
            info = json.loads(marker.read_text(encoding="utf-8"))
            alive = abs(psutil.Process(info["pid"]).create_time() - info["create_time"]) < 1.0
        except (psutil.Error, ValueError, KeyError, OSError):
            alive = False
        if not alive:
            stale += 1
    return stale


def run_doctor(*, db_path: Path | None = None, q_base: Path | None = None,
               sb_base: Path | None = None) -> list[Check]:
    """Read-only self-check of yuma's own state and environment."""
    checks: list[Check] = []

    # 1. Policy & kill switch
    pol = None
    pfile = policy_path()
    try:
        pol = load_policy(pfile)
        if pfile.exists():
            checks.append(Check("policy", "ok", f"{len(pol.rules)} rule(s) loaded from {pfile.name}"))
        else:
            checks.append(Check("policy", "ok", "no policy.toml yet (defaults: observe only; run `yuma policy --init`)"))
    except PolicyError as e:
        checks.append(Check("policy", "bad", str(e)))

    if is_paused():
        checks.append(Check("kill_switch", "warn", "PAUSED: automatic actions are disabled (`yuma resume` to lift)"))
    else:
        checks.append(Check("kill_switch", "ok", "active (not paused)"))

    # 2. SQLite database integrity + WAL size (read-only: never creates or mutates yuma.db)
    dbp = db_path or (state_dir() / "yuma.db")
    if not dbp.exists():
        checks.append(Check("database", "ok", f"not created yet ({dbp.name})"))
    else:
        try:
            with Store(dbp, readonly=True) as st:
                qc = st.db.execute("PRAGMA quick_check").fetchone()[0]
                jmode = st.db.execute("PRAGMA journal_mode").fetchone()[0]
            db_size = dbp.stat().st_size
            wal = Path(str(dbp) + "-wal")
            wal_size = wal.stat().st_size if wal.exists() else 0
            status = "ok" if qc == "ok" and wal_size < 50 * 1024**2 else ("bad" if qc != "ok" else "warn")
            checks.append(Check("database", status, f"{qc} ({jmode}), db {_hb(db_size)}, wal {_hb(wal_size)}"))
        except (sqlite3.DatabaseError, OSError) as e:
            checks.append(Check("database", "bad", f"error opening {dbp}: {e}"))

    # 2b. Watch log size check
    wlog = app_dir() / "watch.log"
    if wlog.exists():
        try:
            wsize = wlog.stat().st_size
            checks.append(Check("watch_log", "warn" if wsize > 5 * 1024**2 else "ok", f"watch.log {_hb(wsize)}"))
        except OSError:
            pass

    # 3. Quarantine bloat
    keep_days = pol.keep_days if pol else 14
    qh = quarantine_health(keep_days, q_base)
    q_bytes = qh["bytes"]
    q_runs = len(qh["runs"])
    q_status = "warn" if q_bytes >= 5 * 1024**3 else "ok"
    checks.append(Check("quarantine", q_status,
                        f"{q_runs} run(s), {_hb(q_bytes)} held" + (" (`yuma purge` frees it)" if q_status == "warn" else "")))

    # 4. Stale sandboxes
    stale = _stale_sandboxes(sb_base)
    checks.append(Check("sandboxes", "warn" if stale else "ok",
                        f"{stale} stale sandbox folder(s) (`yuma sweep` to remove)" if stale else "none stale"))

    # 5. Temp roots & elevation
    roots = temp_roots()
    checks.append(Check("temp_roots", "ok" if roots else "warn", ", ".join(roots) or "no temp roots found"))
    checks.append(Check("privileges", "ok",
                        "elevated (admin)" if is_admin() else "standard user (admin targets & HKLM startup entries locked)"))
    checks.append(Check("state_dir", "ok", str(app_dir())))
    return checks
