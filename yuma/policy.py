"""Policy file: which temp families yuma may act on by itself, how old they must be, and thresholds.

Autonomy levels, per rule, lowest to highest:
  observe     only counted and charted
  suggest     alert with the proposed action, touch nothing
  quarantine  move old files to the quarantine folder (undo-able)
  delete      permanently delete old files
Anything not matched by a rule is observe. A PAUSE file is a global kill switch for all actions.
"""
import fnmatch
import math
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path

from yuma.fsio import atomic_write_text
from yuma.paths import state_dir

MODES = ("observe", "suggest", "quarantine", "delete")
REAP_MODES = ("off", "suggest", "auto")
CACHES_MODES = ("observe", "suggest", "clear")
BUILD_COSTS = ("instant", "fast", "heavy")
_RULE_KEYS = frozenset({"match", "age_days", "mode", "reap"})
_TOP_SECTIONS = frozenset({"general", "rule", "stale", "builds", "memory", "quarantine"})


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    match: str
    age_days: float = 7.0
    mode: str = "observe"
    reap: str = "suggest"  # orphan processes holding this family's dirs

    def level(self) -> int:
        return MODES.index(self.mode)


@dataclass
class Policy:
    # safety
    max_gb_per_run: float = 5.0
    keep_days: int = 14  # quarantine retention
    # cadence
    interval_minutes: int = 15
    full_every_minutes: int = 60
    # triggers
    idle_minutes: float = 10.0  # quarantine/delete only while the user is idle (or emergency/logon)
    low_disk_gb: float = 10.0
    emergency_age_days: float = 1.0  # age cutoff used while disk is low
    min_gain_mb: float = 200.0  # skip a clean that would free less than this
    # detectors
    temp_gb: float = 5.0
    rate_mb_per_hour: float = 500.0
    rate_entries_per_hour: float = 30.0
    spike_sigma: float = 3.0
    new_family_min_entries: int = 5
    new_family_min_mb: float = 100.0
    alert_cooldown_hours: float = 6.0
    health_min_score: int = 60  # alert when the health score drops below this
    startup_alerts: bool = True  # alert when a new startup entry appears
    startup_unused_days: float = 7.0  # flag a running startup app with no window for this long
    # orphan reaper
    reap_grace_minutes: float = 30.0
    reap_max_cpu_percent: float = 10.0
    # Linux: also report groups whose parent died and that were adopted by init or the session's
    # `systemd --user` (desktop apps have that parent too, so these are only ever suggested, never
    # killed automatically)
    reap_reparented: bool = False
    # Claude Code session scratch in %TEMP%\claude (whole idle sessions, see scratch.py)
    scratch_mode: str = "suggest"  # observe | suggest | quarantine | delete
    scratch_age_days: float = 3.0
    scratch_emergency_idle_hours: float = 2.0  # on a low disk, idle this long is enough (live ones never go)
    # whole-drive watch: alert when free space falls faster than this
    disk_drop_gb_per_day: float = 20.0
    # package-manager caches, cleared by the tools' own commands (see devcache.py)
    caches_mode: str = "suggest"  # observe | suggest | clear
    caches_gb: float = 2.0  # suggest or clear once the caches together pass this
    caches_every_days: float = 7.0  # at most one automatic clear per this many days
    # hiberfil.sys: only ever suggested (changing it needs admin), see hibernate.py
    hibernate_alerts: bool = True  # on low disk, suggest turning hibernation off or reduced
    # declarative extensions (all observe/disabled by default so existing policy.toml stays identical)
    stale_mode: str = "observe"  # observe | suggest | quarantine | delete
    stale_idle_hours: float = 6.0
    builds_mode: str = "observe"  # observe | suggest | quarantine | delete
    builds_idle_minutes: float = 30.0
    builds_max_cost: str = "fast"  # instant | fast | heavy
    builds_paths: list[str] = field(default_factory=list)
    quarantine_max_gb: float = 0.0  # 0 = unlimited (only keep_days applies)
    memory_alert_pct: float = 90.0
    memory_commit_alert_pct: float = 90.0
    dnd_defer_processes: bool = True  # defer automatic cache clears while heavy build tools run
    # scheduled ticks: after quiet ones the gap doubles up to this many intervals (alerts reset it)
    adaptive_ticks: bool = True
    adaptive_max_factor: float = 4.0
    battery_saver: bool = True  # on battery or in Low Power Mode, ticks skip the full snapshot and extras
    purge_warn_hours: float = 24.0  # notify this long before a quarantine run is purged (0 = never)
    rules: list[Rule] = field(default_factory=list)

    def rule_for(self, name: str) -> Rule | None:
        n = name.lower()
        for r in self.rules:
            if fnmatch.fnmatchcase(n, r.match.lower()):
                return r
        return None

    def rule_for_family(self, family: str, sample: str = "") -> Rule | None:
        return self.rule_for(sample) if sample else self.rule_for(family)


def policy_path() -> Path:
    return state_dir() / "policy.toml"


_GENERAL_FIELDS = {f.name: f for f in fields(Policy) if f.name not in ("rules", "builds_paths")}
_POSITIVE_FIELDS = frozenset({"max_gb_per_run", "interval_minutes", "full_every_minutes", "keep_days",
                              "temp_gb", "rate_mb_per_hour", "rate_entries_per_hour", "spike_sigma",
                              "caches_gb", "caches_every_days", "stale_idle_hours", "builds_idle_minutes",
                              "adaptive_max_factor"})
_NONNEG_FIELDS = frozenset({"idle_minutes", "low_disk_gb", "emergency_age_days", "min_gain_mb",
                            "new_family_min_entries", "new_family_min_mb", "alert_cooldown_hours",
                            "health_min_score", "startup_unused_days", "reap_grace_minutes",
                            "reap_max_cpu_percent", "scratch_age_days", "scratch_emergency_idle_hours",
                            "disk_drop_gb_per_day", "quarantine_max_gb", "memory_alert_pct",
                            "memory_commit_alert_pct", "purge_warn_hours"})


def _coerce_field(section: str, key: str, val, expected_val):
    if isinstance(expected_val, bool):
        if not isinstance(val, bool):
            raise PolicyError(f"[{section}] {key} must be a boolean (true/false), got {val!r}")
        return val
    if isinstance(expected_val, int):
        if isinstance(val, bool) or not isinstance(val, int):
            raise PolicyError(f"[{section}] {key} must be an integer, got {val!r}")
        return val
    if isinstance(expected_val, float):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise PolicyError(f"[{section}] {key} must be a number, got {val!r}")
        fval = float(val)
        if not math.isfinite(fval):
            raise PolicyError(f"[{section}] {key} must be finite, got {val!r}")
        return fval
    if isinstance(expected_val, str):
        if not isinstance(val, str):
            raise PolicyError(f"[{section}] {key} must be a string, got {val!r}")
        return val
    return val


def _apply_section(pol: Policy, section: str, mapping: dict, prefix: str = "") -> None:
    if not isinstance(mapping, dict):
        raise PolicyError(f"[{section}] must be a table")
    for key, val in mapping.items():
        attr = f"{prefix}{key}"
        if attr == "builds_paths":
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise PolicyError(f"[{section}] {key} must be a list of paths")
            pol.builds_paths = list(val)
            continue
        if attr not in _GENERAL_FIELDS:
            raise PolicyError(f"unknown setting [{section}] {key}")
        cur = getattr(pol, attr)
        coerced = _coerce_field(section, key, val, cur)
        if attr in _POSITIVE_FIELDS and coerced <= 0:
            raise PolicyError(f"[{section}] {key} must be > 0, got {coerced!r}")
        if attr in _NONNEG_FIELDS and coerced < 0:
            raise PolicyError(f"[{section}] {key} must be >= 0, got {coerced!r}")
        setattr(pol, attr, coerced)


def _parse(data: dict) -> Policy:
    unknown_top = set(data) - _TOP_SECTIONS
    if unknown_top:
        raise PolicyError(f"unknown top-level section(s): {', '.join(sorted(unknown_top))}")
    pol = Policy()
    _apply_section(pol, "general", data.get("general", {}))
    if "stale" in data:
        _apply_section(pol, "stale", data["stale"], prefix="stale_")
    if "builds" in data:
        _apply_section(pol, "builds", data["builds"], prefix="builds_")
    if "memory" in data:
        _apply_section(pol, "memory", data["memory"], prefix="memory_")
    if "quarantine" in data:
        qsec = dict(data["quarantine"])
        if "keep_days" in qsec:
            _apply_section(pol, "quarantine", {"keep_days": qsec.pop("keep_days")})
        if qsec:
            _apply_section(pol, "quarantine", qsec, prefix="quarantine_")
    for mode_key in ("scratch_mode", "stale_mode", "builds_mode"):
        if getattr(pol, mode_key) not in MODES:
            raise PolicyError(f"{mode_key} must be one of {', '.join(MODES)}")
    if pol.caches_mode not in CACHES_MODES:
        raise PolicyError(f"[general] caches_mode must be one of {', '.join(CACHES_MODES)}")
    if pol.builds_max_cost not in BUILD_COSTS:
        raise PolicyError(f"builds_max_cost must be one of {', '.join(BUILD_COSTS)}")
    raw_rules = data.get("rule", [])
    if not isinstance(raw_rules, list):
        raise PolicyError("[[rule]] must be an array of tables")
    for raw in raw_rules:
        if not isinstance(raw, dict):
            raise PolicyError("every [[rule]] entry must be a table")
        unknown_rule = set(raw) - _RULE_KEYS
        if unknown_rule:
            raise PolicyError(f"unknown key(s) in [[rule]]: {', '.join(sorted(unknown_rule))}")
        if "match" not in raw or not isinstance(raw["match"], str) or not raw["match"].strip():
            raise PolicyError("every [[rule]] needs a non-empty string 'match' glob")
        age_raw = raw.get("age_days", 7.0)
        if isinstance(age_raw, bool) or not isinstance(age_raw, (int, float)) or not math.isfinite(float(age_raw)):
            raise PolicyError(f"rule '{raw['match']}': age_days must be a finite number")
        rule = Rule(match=raw["match"], age_days=float(age_raw),
                    mode=raw.get("mode", "observe"), reap=raw.get("reap", "suggest"))
        if rule.mode not in MODES:
            raise PolicyError(f"rule '{rule.match}': mode must be one of {', '.join(MODES)}")
        if rule.reap not in REAP_MODES:
            raise PolicyError(f"rule '{rule.match}': reap must be one of {', '.join(REAP_MODES)}")
        if rule.age_days < 0:
            raise PolicyError(f"rule '{rule.match}': age_days must be >= 0")
        pol.rules.append(rule)
    return pol


def load_policy(path: Path | None = None) -> Policy:
    """Missing file = all defaults, no rules: everything is observe-only."""
    path = path or policy_path()
    if not path.exists():
        return Policy()
    try:
        return _parse(tomllib.loads(path.read_text(encoding="utf-8")))
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{path}: {e}") from e


STARTER = """\
# yuma policy. Rules are checked top to bottom, first match wins. `match` is a glob on the
# top-level name inside %TEMP% / C:\\Windows\\Temp. Nothing unmatched is ever touched.
# mode: observe | suggest | quarantine | delete      reap (orphan processes): off | suggest | auto

[general]
max_gb_per_run = 5          # hard cap per automatic run
keep_days = 14              # quarantine retention
interval_minutes = 15       # for `yuma watch --install`
idle_minutes = 10           # quarantine/delete only after this much user idle time
low_disk_gb = 10            # below this free space: emergency mode, age cutoff drops
emergency_age_days = 1
min_gain_mb = 200           # skip a clean worth less than this
temp_gb = 5                 # alert when temp grows past this
rate_mb_per_hour = 500      # alert when a family grows faster than this
rate_entries_per_hour = 30  # ...or creates this many new entries per hour
startup_alerts = true       # alert when a new app registers itself to start automatically
startup_unused_days = 7     # flag startup apps that run but never show a window for this long
scratch_mode = "suggest"    # Claude Code sessions in %TEMP%\\claude: observe | suggest | quarantine | delete
scratch_age_days = 3        # a session is idle when nothing in it was written for this long
scratch_emergency_idle_hours = 2  # ...on a low disk, hours are enough; sessions in use are never touched
disk_drop_gb_per_day = 20   # alert when free space on the temp drive falls faster than this
caches_mode = "suggest"     # npm/pip/uv/pnpm/yarn caches: observe | suggest | clear (the tools' own commands)
caches_gb = 2               # ...once they add up to more than this
caches_every_days = 7       # at most one automatic cache clear per this many days
hibernate_alerts = true     # on low disk, suggest `yuma hibernate off|reduced` when hiberfil.sys exists
adaptive_ticks = true       # quiet scheduled ticks space themselves out, up to adaptive_max_factor x interval
adaptive_max_factor = 4
battery_saver = true        # on battery / Low Power Mode: quick snapshots only, extras wait for power
purge_warn_hours = 24       # notify this long before a quarantine run is purged for good

[[rule]]
match = "webscout-*"
age_days = 1
mode = "quarantine"
reap = "suggest"

[[rule]]
match = "wl-*"
age_days = 1
mode = "quarantine"
reap = "suggest"

[[rule]]
match = "msedge_url_fetcher_*"
age_days = 1
mode = "quarantine"

[[rule]]
match = "scoped_dir*"
age_days = 1
mode = "quarantine"

[[rule]]
match = "*.tmp"
age_days = 3
mode = "suggest"
"""


def write_starter(path: Path | None = None, force: bool = False) -> Path:
    path = path or policy_path()
    if path.exists() and not force:
        raise FileExistsError(str(path))
    atomic_write_text(path, STARTER)
    return path


# --- global kill switch -------------------------------------------------------------------

def pause_file() -> Path:
    return state_dir() / "PAUSE"


def is_paused() -> bool:
    return pause_file().exists()


def pause(reason: str = "") -> None:
    atomic_write_text(pause_file(), reason or "paused")


def resume() -> bool:
    try:
        pause_file().unlink()
        return True
    except FileNotFoundError:
        return False
