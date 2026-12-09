"""SQLite history: snapshots per family, plus an event log of alerts and automatic actions."""
import json
import sqlite3
import threading
import time
from pathlib import Path

from yuma.paths import state_dir
from yuma.snapshot import FamilyStat, Snapshot

_SCHEMA = """
CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, full INTEGER NOT NULL, free_bytes INTEGER, disk_bytes INTEGER);
CREATE TABLE IF NOT EXISTS family_stats(
  snapshot_id INTEGER NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  family TEXT NOT NULL, entries INTEGER, files INTEGER, bytes INTEGER, oldest REAL, newest REAL, sample TEXT);
CREATE INDEX IF NOT EXISTS ix_fs_snap ON family_stats(snapshot_id);
CREATE INDEX IF NOT EXISTS ix_snap_ts ON snapshots(ts);
CREATE INDEX IF NOT EXISTS ix_snap_full_ts ON snapshots(full, ts);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, key TEXT, family TEXT,
  message TEXT, data TEXT, dry_run INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_ev ON events(kind, key, ts);
CREATE INDEX IF NOT EXISTS ix_ev_ts ON events(ts);
CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, source TEXT NOT NULL, target TEXT, dry_run INTEGER DEFAULT 0,
  duration_s REAL, workers INTEGER, scanned INTEGER, files INTEGER, bytes_freed INTEGER, bytes_expected INTEGER,
  locked INTEGER, locked_bytes INTEGER, errors INTEGER, skipped_age INTEGER, skipped_links INTEGER,
  skipped_excluded INTEGER, quarantine_run TEXT, locked_top TEXT);
CREATE INDEX IF NOT EXISTS ix_runs_ts ON runs(ts);
CREATE TABLE IF NOT EXISTS startup_log(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, key TEXT NOT NULL, name TEXT, source TEXT, action TEXT,
  before TEXT, after TEXT, ok INTEGER, dry_run INTEGER DEFAULT 0, undone INTEGER DEFAULT 0, via TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_slog_key ON startup_log(key, ts);
CREATE TABLE IF NOT EXISTS startup_seen(
  key TEXT PRIMARY KEY, name TEXT, source TEXT, command TEXT, first_seen REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS startup_usage(
  key TEXT PRIMARY KEY, first_seen REAL, last_running REAL, last_window REAL,
  samples INTEGER DEFAULT 0, running_samples INTEGER DEFAULT 0, window_samples INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS boots(
  boot_start INTEGER PRIMARY KEY, recorded REAL, desktop_s REAL, settle_s REAL, settled INTEGER,
  boot_ms INTEGER, main_ms INTEGER, post_ms INTEGER, win_apps INTEGER,
  enabled INTEGER, est_ms INTEGER, enabled_keys TEXT);
CREATE TABLE IF NOT EXISTS startup_obs(
  boot_start INTEGER NOT NULL, label TEXT NOT NULL, source TEXT NOT NULL,
  cpu_s REAL, io_mb REAL, rss_mb REAL, offset_s REAL, degr_ms INTEGER,
  PRIMARY KEY(boot_start, label, source));
CREATE TABLE IF NOT EXISTS mem_sys_hourly(
  hour INTEGER PRIMARY KEY, n INTEGER, pct_sum REAL, pct_peak REAL, used_sum REAL, commit_sum REAL, commit_n INTEGER);
CREATE TABLE IF NOT EXISTS mem_hourly(
  hour INTEGER NOT NULL, name TEXT NOT NULL, rss_sum REAL, rss_peak INTEGER, PRIMARY KEY(hour, name));
CREATE TABLE IF NOT EXISTS mem_boot(
  boot_start INTEGER PRIMARY KEY, ts REAL, used INTEGER, unowned INTEGER, nonpaged INTEGER, paged INTEGER,
  commit_total INTEGER);
"""

RUN_FIELDS = ("ts", "source", "target", "dry_run", "duration_s", "workers", "scanned", "files", "bytes_freed",
              "bytes_expected", "locked", "locked_bytes", "errors", "skipped_age", "skipped_links",
              "skipped_excluded", "quarantine_run", "locked_top")
_SQL_CHUNK = 900
_SCHEMA_VERSION = 1


class Store:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path else state_dir() / "yuma.db"
        self._lock = threading.RLock()
        self.db = sqlite3.connect(self.path, timeout=15.0, check_same_thread=False)
        with self._lock:
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA busy_timeout=5000")
            try:
                # before WAL: switching the journal writes the file header, after which a new
                # database keeps auto_vacuum=NONE (prune() converts such a file once, see there)
                self.db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                self.db.execute("PRAGMA journal_mode=WAL")
                self.db.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.DatabaseError:
                pass
            ver = self.db.execute("PRAGMA user_version").fetchone()[0]
            if ver < _SCHEMA_VERSION:
                self.db.executescript(_SCHEMA)
                self.db.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                self.db.commit()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self.db.close()

    def add_snapshot(self, snap: Snapshot) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO snapshots(ts, full, free_bytes, disk_bytes) VALUES (?,?,?,?)",
                (snap.ts, int(snap.full), snap.free_bytes, snap.disk_bytes))
            sid = cur.lastrowid
            self.db.executemany(
                "INSERT INTO family_stats VALUES (?,?,?,?,?,?,?,?)",
                [(sid, f.family, f.entries, f.files, f.bytes, f.oldest, f.newest, f.sample)
                 for f in snap.families.values()])
            self.db.commit()
            return sid

    TOTAL_FAMILY = "(total)"

    def snapshots(self, since: float | None = None, full_only: bool = False, *, last_n: int | None = None,
                  totals_only: bool = False) -> list[Snapshot]:
        """Snapshots from `since` on, oldest first. last_n: also reach back far enough to include the
        newest n (leak detection wants 6 h of history and a 20-snapshot baseline, whichever is longer).
        totals_only: one synthetic family per snapshot holding the sums (SQL GROUP BY), for callers that
        only need total_bytes / total_files / total_entries / free space: health, forecast. Builds a
        handful of objects per snapshot instead of one per family."""
        since = since or 0
        if last_n:
            with self._lock:
                row = self.db.execute("SELECT ts FROM snapshots" + (" WHERE full = 1" if full_only else "")
                                      + " ORDER BY ts DESC, id DESC LIMIT 1 OFFSET ?", (last_n - 1,)).fetchone()
            if row is not None:
                since = min(since, row[0])
            else:
                since = 0
        if totals_only:
            return self._snapshot_totals(since, full_only)
        q = "SELECT id, ts, full, free_bytes, disk_bytes FROM snapshots WHERE ts >= ?"
        if full_only:
            q += " AND full = 1"
        with self._lock:
            rows = self.db.execute(q + " ORDER BY ts, id", (since,)).fetchall()
            if not rows:
                return []
            by_id: dict[int, Snapshot] = {}
            out: list[Snapshot] = []
            for sid, ts, full, free, disk in rows:
                snap = Snapshot(ts=ts, full=bool(full), free_bytes=free or 0, disk_bytes=disk or 0)
                by_id[sid] = snap
                out.append(snap)
            sids = list(by_id)
            for i in range(0, len(sids), _SQL_CHUNK):
                chunk = sids[i:i + _SQL_CHUNK]
                ph = ",".join("?" * len(chunk))
                for sid, fam, entries, files, nbytes, oldest, newest, sample in self.db.execute(
                        f"SELECT snapshot_id, family, entries, files, bytes, oldest, newest, sample "
                        f"FROM family_stats WHERE snapshot_id IN ({ph})", chunk):
                    by_id[sid].families[fam] = FamilyStat(fam, entries, files, nbytes, oldest, newest, sample)
            return out

    def _snapshot_totals(self, since: float, full_only: bool) -> list[Snapshot]:
        q = ("SELECT s.ts, s.full, s.free_bytes, s.disk_bytes, COALESCE(SUM(f.entries),0), "
             "COALESCE(SUM(f.files),0), COALESCE(SUM(f.bytes),0), MIN(f.oldest), MAX(f.newest) "
             "FROM snapshots s LEFT JOIN family_stats f ON f.snapshot_id = s.id WHERE s.ts >= ?")
        if full_only:
            q += " AND s.full = 1"
        q += " GROUP BY s.id ORDER BY s.ts, s.id"
        with self._lock:
            rows = self.db.execute(q, (since,)).fetchall()
        out = []
        for ts, full, free, disk, entries, files, nbytes, oldest, newest in rows:
            snap = Snapshot(ts=ts, full=bool(full), free_bytes=free or 0, disk_bytes=disk or 0)
            if entries or files or nbytes:
                snap.families[self.TOTAL_FAMILY] = FamilyStat(self.TOTAL_FAMILY, entries, files, nbytes,
                                                              oldest or 0.0, newest or 0.0, "")
            out.append(snap)
        return out

    def last_snapshot(self, full_only: bool = False) -> Snapshot | None:
        q = "SELECT id, ts, full, free_bytes, disk_bytes FROM snapshots"
        if full_only:
            q += " WHERE full = 1"
        q += " ORDER BY ts DESC, id DESC LIMIT 1"
        with self._lock:
            row = self.db.execute(q).fetchone()
            if row is None:
                return None
            sid, ts, full, free, disk = row
            snap = Snapshot(ts=ts, full=bool(full), free_bytes=free or 0, disk_bytes=disk or 0)
            for frow in self.db.execute(
                    "SELECT family, entries, files, bytes, oldest, newest, sample FROM family_stats "
                    "WHERE snapshot_id=?", (sid,)):
                snap.families[frow[0]] = FamilyStat(*frow)
            return snap

    def add_run(self, **run) -> None:
        """One clean/scan pass over one target. Unknown keys are an error, missing ones are NULL."""
        bad = set(run) - set(RUN_FIELDS)
        if bad:
            raise ValueError(f"unknown run field(s): {', '.join(sorted(bad))}")
        run.setdefault("ts", time.time())
        if isinstance(run.get("locked_top"), list):
            run["locked_top"] = json.dumps(run["locked_top"])
        run["dry_run"] = int(bool(run.get("dry_run")))
        cols = list(run)
        with self._lock:
            self.db.execute(f"INSERT INTO runs({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                            [run[c] for c in cols])
            self.db.commit()

    def runs(self, since: float | None = None, include_dry: bool = False) -> list[dict]:
        q = f"SELECT {','.join(RUN_FIELDS)} FROM runs WHERE ts >= ?"
        if not include_dry:
            q += " AND dry_run = 0"
        with self._lock:
            rows = self.db.execute(q + " ORDER BY ts", (since or 0,)).fetchall()
        out = []
        for row in rows:
            r = dict(zip(RUN_FIELDS, row))
            r["dry_run"] = bool(r["dry_run"])
            r["locked_top"] = json.loads(r["locked_top"]) if r["locked_top"] else []
            out.append(r)
        return out

    DETAIL_DAYS = 7  # snapshots this recent are all kept; older ones thin to one per THIN_S
    THIN_S = 6 * 3600

    def prune(self, keep_days: int = 90, now: float | None = None) -> None:
        """Drops history past keep_days, thins snapshots older than DETAIL_DAYS, and gives the freed
        pages back to the file system. Every 15-minute tick stores a row per temp family (hundreds):
        kept whole for 90 days that is about 3 million rows, 330 MB. Leak detection reads 6 hours,
        the digest 7 days; the 30-day report and forecasts only need a few points a day, so past
        DETAIL_DAYS one snapshot per THIN_S stays (a full one where there is one)."""
        now = now if now is not None else time.time()
        cutoff = now - keep_days * 86400
        boot_cutoff = now - max(keep_days, 180) * 86400
        thin_before = now - self.DETAIL_DAYS * 86400
        with self._lock:
            self.db.execute("DELETE FROM snapshots WHERE ts < ?", (cutoff,))
            self.db.execute(
                "DELETE FROM snapshots WHERE ts < ? AND id NOT IN ("
                " SELECT COALESCE(MIN(CASE WHEN full = 1 THEN id END), MIN(id)) FROM snapshots"
                " WHERE ts < ? GROUP BY CAST(ts / ? AS INTEGER))", (thin_before, thin_before, self.THIN_S))
            self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self.db.execute("DELETE FROM runs WHERE ts < ?", (cutoff,))
            self.db.execute("DELETE FROM mem_sys_hourly WHERE hour < ?", (cutoff,))
            self.db.execute("DELETE FROM mem_hourly WHERE hour < ?", (cutoff,))
            self.db.execute("DELETE FROM startup_log WHERE ts < ? AND (dry_run=1 OR ok=0 OR undone=1)", (cutoff,))
            self.db.execute("DELETE FROM boots WHERE boot_start < ?", (boot_cutoff,))
            self.db.execute("DELETE FROM startup_obs WHERE boot_start < ?", (boot_cutoff,))
            self.db.execute("DELETE FROM mem_boot WHERE boot_start < ?", (boot_cutoff,))
            self.db.commit()
            try:
                if self.db.execute("PRAGMA auto_vacuum").fetchone()[0] == 0:
                    # made before auto_vacuum was set (or set too late): one full VACUUM switches the
                    # file over; until then deleted rows are reused but the file never shrinks
                    self.db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                    self.db.execute("VACUUM")
                else:
                    # each step frees one page: fetch them all, or only the first page is returned
                    self.db.execute("PRAGMA incremental_vacuum").fetchall()
            except sqlite3.DatabaseError:
                pass

    def add_event(self, kind: str, message: str, *, key: str | None = None, family: str | None = None,
                  data: dict | None = None, dry_run: bool = False, ts: float | None = None) -> None:
        with self._lock:
            self.db.execute(
                "INSERT INTO events(ts, kind, key, family, message, data, dry_run) VALUES (?,?,?,?,?,?,?)",
                (ts if ts is not None else time.time(), kind, key, family, message,
                 json.dumps(data) if data is not None else None, int(dry_run)))
            self.db.commit()

    def add_events(self, events: list[dict]) -> None:
        """Batch-insert events in a single transaction."""
        if not events:
            return
        now = time.time()
        rows = [
            (e.get("ts") if e.get("ts") is not None else now, e["kind"], e.get("key"), e.get("family"),
             e["message"], json.dumps(e["data"]) if e.get("data") is not None else None, int(bool(e.get("dry_run"))))
            for e in events
        ]
        with self._lock:
            self.db.executemany(
                "INSERT INTO events(ts, kind, key, family, message, data, dry_run) VALUES (?,?,?,?,?,?,?)", rows)
            self.db.commit()

    def events(self, since: float | None = None, kind: str | None = None, limit: int = 500) -> list[dict]:
        q, args = "SELECT ts, kind, key, family, message, data, dry_run FROM events WHERE ts >= ?", [since or 0]
        if kind:
            q += " AND kind = ?"
            args.append(kind)
        q += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self.db.execute(q, args).fetchall()
        return [
            {"ts": r[0], "kind": r[1], "key": r[2], "family": r[3], "message": r[4],
             "data": json.loads(r[5]) if r[5] else None, "dry_run": bool(r[6])}
            for r in rows
        ]

    def recently(self, kind: str, key: str, within_s: float, now: float | None = None) -> bool:
        """Was an event of this kind and key logged inside the window? (alert cooldown)"""
        t = (now if now is not None else time.time()) - within_s
        with self._lock:
            row = self.db.execute(
                "SELECT 1 FROM events WHERE kind=? AND key=? AND ts>=? AND dry_run=0 LIMIT 1", (kind, key, t)).fetchone()
        return row is not None

    # ---- startup apps ----
    def startup_log_add(self, *, key: str, name: str, source: str, action: str, before: dict | None,
                        after: dict | None, ok: bool, dry_run: bool = False, via: str = "", detail: str = "",
                        ts: float | None = None) -> int:
        with self._lock:
            cur = self.db.execute(
                "INSERT INTO startup_log(ts,key,name,source,action,before,after,ok,dry_run,via,detail) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (ts if ts is not None else time.time(), key, name, source, action, json.dumps(before),
                 json.dumps(after), int(ok), int(dry_run), via, detail))
            self.db.commit()
            return cur.lastrowid

    def startup_log(self, limit: int = 50, undoable_only: bool = False) -> list[dict]:
        q = ("SELECT id,ts,key,name,source,action,before,after,ok,dry_run,undone,via,detail FROM startup_log")
        if undoable_only:
            q += " WHERE ok=1 AND dry_run=0 AND undone=0 AND action IN ('enable','disable')"
        with self._lock:
            rows = self.db.execute(q + " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        cols = ("id", "ts", "key", "name", "source", "action", "before", "after", "ok", "dry_run", "undone",
                "via", "detail")
        out = []
        for r in rows:
            d = dict(zip(cols, r))
            d["before"] = json.loads(d["before"]) if d["before"] else None
            d["after"] = json.loads(d["after"]) if d["after"] else None
            out.append(d)
        return out

    def startup_log_settle(self, log_id: int, *, ok: bool, after: dict | None, detail: str = "") -> None:
        """Finish a write-ahead startup_log row once the change succeeded or failed."""
        with self._lock:
            self.db.execute("UPDATE startup_log SET ok=?, after=?, detail=? WHERE id=?",
                            (int(ok), json.dumps(after), detail, log_id))
            self.db.commit()

    def startup_log_mark_undone(self, log_id: int) -> None:
        with self._lock:
            self.db.execute("UPDATE startup_log SET undone=1 WHERE id=?", (log_id,))
            self.db.commit()

    def startup_touched_services(self) -> set[str]:
        """Keys of services yuma ever disabled, so they stay listed (and can be re-enabled) while stopped."""
        with self._lock:
            rows = self.db.execute("SELECT DISTINCT key FROM startup_log WHERE source='service' AND ok=1 "
                                   "AND dry_run=0").fetchall()
        return {r[0] for r in rows}

    def startup_seen_all(self) -> dict[str, dict]:
        with self._lock:
            rows = self.db.execute("SELECT key,name,source,command,first_seen,last_seen FROM startup_seen").fetchall()
        return {r[0]: {"name": r[1], "source": r[2], "command": r[3], "first_seen": r[4], "last_seen": r[5]}
                for r in rows}

    def startup_seen_upsert(self, rows: list[tuple[str, str, str, str]], now: float) -> None:
        with self._lock:
            self.db.executemany(
                "INSERT INTO startup_seen(key,name,source,command,first_seen,last_seen) VALUES (?,?,?,?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET last_seen=excluded.last_seen, command=excluded.command",
                [(k, n, s, c, now, now) for k, n, s, c in rows])
            self.db.commit()

    def startup_usage_all(self) -> dict[str, dict]:
        cols = ("key", "first_seen", "last_running", "last_window", "samples", "running_samples", "window_samples")
        with self._lock:
            rows = self.db.execute(f"SELECT {','.join(cols)} FROM startup_usage").fetchall()
        return {r[0]: dict(zip(cols, r)) for r in rows}

    def startup_usage_bump(self, key: str, now: float, running: bool, window: bool) -> None:
        self.startup_usage_bump_many([(key, now, running, window)])

    def startup_usage_bump_many(self, rows: list[tuple[str, float, bool, bool]]) -> None:
        if not rows:
            return
        params = [
            (key, now, now if running else None, now if window else None, int(running), int(window),
             int(running), int(window), int(running), now, int(window), now)
            for key, now, running, window in rows
        ]
        with self._lock:
            self.db.executemany(
                "INSERT INTO startup_usage(key,first_seen,last_running,last_window,samples,running_samples,window_samples)"
                " VALUES (?,?,?,?,1,?,?) ON CONFLICT(key) DO UPDATE SET samples=samples+1,"
                " running_samples=running_samples+?, window_samples=window_samples+?,"
                " last_running=CASE WHEN ? THEN ? ELSE last_running END,"
                " last_window=CASE WHEN ? THEN ? ELSE last_window END",
                params)
            self.db.commit()

    # ---- boot timing ----
    BOOT_MATCH_S = 300  # two sources describing the same boot differ by less than this

    def boot_upsert(self, boot_start: float, *, keep_first: tuple = ("enabled", "est_ms", "enabled_keys"),
                    **fields) -> int:
        """Create or update the row for one boot. Fields left as None never erase data; fields named in
        `keep_first` are written only when the row has none yet (the config as first seen)."""
        with self._lock:
            row = self.db.execute("SELECT boot_start FROM boots WHERE boot_start BETWEEN ? AND ? "
                                  "ORDER BY ABS(boot_start - ?) LIMIT 1",
                                  (boot_start - self.BOOT_MATCH_S, boot_start + self.BOOT_MATCH_S, boot_start)).fetchone()
            key = row[0] if row else int(boot_start)
            if not row:
                self.db.execute("INSERT INTO boots(boot_start, recorded) VALUES (?,?)", (key, time.time()))
            for col, val in fields.items():
                if val is None:
                    continue
                if isinstance(val, (list, dict)):
                    val = json.dumps(val)
                if col in keep_first:
                    self.db.execute(f"UPDATE boots SET {col}=? WHERE boot_start=? AND {col} IS NULL", (val, key))
                else:
                    self.db.execute(f"UPDATE boots SET {col}=? WHERE boot_start=?", (val, key))
            self.db.commit()
            return key

    def boots(self, limit: int = 60) -> list[dict]:
        cols = ("boot_start", "recorded", "desktop_s", "settle_s", "settled", "boot_ms", "main_ms", "post_ms",
                "win_apps", "enabled", "est_ms", "enabled_keys")
        with self._lock:
            rows = self.db.execute(f"SELECT {','.join(cols)} FROM boots ORDER BY boot_start DESC LIMIT ?",
                                   (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(zip(cols, r))
            d["enabled_keys"] = json.loads(d["enabled_keys"]) if d["enabled_keys"] else None
            out.append(d)
        return out

    def obs_add(self, boot_start: int, rows: list[dict]) -> None:
        with self._lock:
            self.db.executemany(
                "INSERT OR REPLACE INTO startup_obs(boot_start,label,source,cpu_s,io_mb,rss_mb,offset_s,degr_ms) "
                "VALUES (?,?,?,?,?,?,?,?)",
                [(boot_start, r["label"], r["source"], r.get("cpu_s"), r.get("io_mb"), r.get("rss_mb"),
                  r.get("offset_s"), r.get("degr_ms")) for r in rows])
            self.db.commit()

    def obs_recent(self, last_boots: int = 5) -> dict[tuple[str, str], list[dict]]:
        """{(source, label): [observation, ...]} from the newest `last_boots` boots that have any."""
        with self._lock:
            starts = [r[0] for r in self.db.execute(
                "SELECT DISTINCT boot_start FROM startup_obs ORDER BY boot_start DESC LIMIT ?", (last_boots,)).fetchall()]
            if not starts:
                return {}
            q = ",".join("?" * len(starts))
            cols = ("label", "source", "cpu_s", "io_mb", "rss_mb", "offset_s", "degr_ms", "boot_start")
            rows = self.db.execute(f"SELECT {','.join(cols)} FROM startup_obs WHERE boot_start IN ({q})", starts).fetchall()
        out: dict[tuple[str, str], list[dict]] = {}
        for r in rows:
            d = dict(zip(cols, r))
            out.setdefault((d["source"], d["label"]), []).append(d)
        return out

    # ---- memory history ----
    def mem_hourly_add(self, ts: float, percent: float, used: int, commit_pct: float | None,
                       groups: dict[str, int]) -> None:
        """Fold one memory sample into the hour it belongs to (running sums, so storage stays tiny)."""
        hour = int(ts // 3600 * 3600)
        with self._lock:
            self.db.execute(
                "INSERT INTO mem_sys_hourly(hour,n,pct_sum,pct_peak,used_sum,commit_sum,commit_n) VALUES (?,1,?,?,?,?,?) "
                "ON CONFLICT(hour) DO UPDATE SET n=n+1, pct_sum=pct_sum+excluded.pct_sum, "
                "pct_peak=max(pct_peak,excluded.pct_peak), used_sum=used_sum+excluded.used_sum, "
                "commit_sum=commit_sum+excluded.commit_sum, commit_n=commit_n+excluded.commit_n",
                (hour, percent, percent, used, commit_pct or 0.0, 1 if commit_pct is not None else 0))
            self.db.executemany(
                "INSERT INTO mem_hourly(hour,name,rss_sum,rss_peak) VALUES (?,?,?,?) "
                "ON CONFLICT(hour,name) DO UPDATE SET rss_sum=rss_sum+excluded.rss_sum, "
                "rss_peak=max(rss_peak,excluded.rss_peak)", [(hour, n, b, b) for n, b in groups.items()])
            self.db.commit()

    def mem_hourly(self, since: float) -> tuple[list[dict], list[dict]]:
        """(system rows, per-app rows) for hours at or after `since`. App average = rss_sum / system n."""
        h0 = int(since // 3600 * 3600)
        with self._lock:
            sys_raw = self.db.execute(
                "SELECT hour,n,pct_sum,pct_peak,used_sum FROM mem_sys_hourly WHERE hour>=? ORDER BY hour", (h0,)).fetchall()
            app_raw = self.db.execute(
                "SELECT hour,name,rss_sum,rss_peak FROM mem_hourly WHERE hour>=?", (h0,)).fetchall()
        sysrows = [{"hour": r[0], "n": r[1], "avg": r[2] / r[1], "peak": r[3], "used": r[4] / r[1]} for r in sys_raw]
        n_by = {r["hour"]: r["n"] for r in sysrows}
        apps = [{"hour": r[0], "name": r[1], "avg": r[2] / n_by[r[0]], "peak": r[3]}
                for r in app_raw if n_by.get(r[0])]
        return sysrows, apps

    def mem_boot_get(self, boot_start: int) -> dict | None:
        with self._lock:
            r = self.db.execute("SELECT ts,used,unowned,nonpaged,paged,commit_total FROM mem_boot WHERE boot_start=?",
                                (boot_start,)).fetchone()
        return dict(zip(("ts", "used", "unowned", "nonpaged", "paged", "commit_total"), r)) if r else None

    def mem_boot_set(self, boot_start: int, ts: float, used: int, unowned: int, nonpaged: int, paged: int,
                     commit_total: int) -> None:
        with self._lock:
            self.db.execute("INSERT OR IGNORE INTO mem_boot VALUES (?,?,?,?,?,?,?)",
                            (boot_start, ts, used, unowned, nonpaged, paged, commit_total))
            self.db.commit()
