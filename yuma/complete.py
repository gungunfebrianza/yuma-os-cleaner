"""Shell completion for values only yuma knows: target names, quarantine runs, Claude Code sessions,
families, cache names, saved plans, startup entries.

`yuma --install-completion` (Typer's own) sets the shell up once; after that, Tab completes these
from the live system. Each completer is quick, prints nothing, and answers [] on any error: a
broken completion must never get in the way of typing.
"""
import os


def _safe(fn):
    def wrapped(incomplete: str = ""):
        try:
            return fn(incomplete or "")
        except Exception:  # noqa: BLE001
            return []

    wrapped.__name__ = fn.__name__
    return wrapped


def _comma_list(choices, incomplete: str) -> list[str]:
    """For comma-separated options: complete the last item, keep the ones already typed."""
    head, _sep, last = incomplete.rpartition(",")
    done = set(head.split(",")) if head else set()
    prefix = head + "," if head else ""
    return [prefix + c for c in sorted(choices) if c.startswith(last) and c not in done]


@_safe
def targets(incomplete: str) -> list[str]:
    from yuma.targets import TARGET_REGISTRY

    return _comma_list(["all", *TARGET_REGISTRY], incomplete)


@_safe
def caches(incomplete: str) -> list[str]:
    from yuma.devcache import CACHES

    return _comma_list(CACHES, incomplete)


@_safe
def quarantine_runs(incomplete: str) -> list[str]:
    from yuma.quarantine import list_runs

    return [r.name for r in reversed(list_runs()) if r.name.startswith(incomplete)][:50]


@_safe
def sessions(incomplete: str) -> list[str]:
    from yuma import scratch

    root = scratch.scratch_root()
    if not root:
        return []
    out = []
    with os.scandir(root) as projects:
        for p in projects:
            if not p.is_dir(follow_symlinks=False):
                continue
            with os.scandir(p.path) as it:
                out += [e.name for e in it if e.is_dir(follow_symlinks=False) and e.name.startswith(incomplete)]
    return sorted(set(out))[:100]


@_safe
def projects(incomplete: str) -> list[str]:
    from yuma import scratch

    root = scratch.scratch_root()
    if not root:
        return []
    with os.scandir(root) as it:
        return sorted(e.name for e in it if e.is_dir(follow_symlinks=False) and e.name.startswith(incomplete))


@_safe
def families(incomplete: str) -> list[str]:
    from yuma.store import Store

    with Store(readonly=True) as st:
        snap = st.last_snapshot()
    names = snap.families if snap else {}
    return sorted(n for n in names if n.startswith(incomplete))[:100]


@_safe
def plans(incomplete: str) -> list[str]:
    from yuma.plans import plans_dir

    ids = sorted((p.name[:-8] for p in plans_dir().glob("*.json.gz")), reverse=True)
    return [i for i in ["last", *ids] if i.startswith(incomplete)]


@_safe
def startup_names(incomplete: str) -> list[str]:
    from yuma.store import Store

    with Store(readonly=True) as st:
        seen = st.startup_seen_all()
    names = {v.get("name") or k for k, v in seen.items()}
    low = incomplete.lower()
    return sorted(n for n in names if n and n.lower().startswith(low))[:100]
