"""Registry of cleanable targets. Paths use %ENV% vars and may contain globs."""
from dataclasses import dataclass, field


@dataclass
class Target:
    name: str
    paths: list[str]
    description: str
    default_enabled: bool = True
    requires_admin: bool = False
    literal: bool = False  # paths are exact filesystem paths: no %VAR% expansion, no globbing
    default_excludes: bool = True  # apply cleaner.DEFAULT_EXCLUDES on top of user excludes


TARGET_REGISTRY: dict[str, Target] = {
    "temp": Target(
        name="temp",
        paths=["%TEMP%", "%TMP%", r"%WINDIR%\Temp"],
        description="User and system temp folders",
    ),
    "windows_update": Target(
        name="windows_update",
        paths=[r"%WINDIR%\SoftwareDistribution\Download"],
        description="Windows Update download cache",
        default_enabled=False,
        requires_admin=True,
    ),
    "browser_chrome": Target(
        name="browser_chrome",
        paths=[r"%LOCALAPPDATA%\Google\Chrome\User Data\*\Cache"],
        description="Chrome cache",
        default_enabled=False,
    ),
    "browser_edge": Target(
        name="browser_edge",
        paths=[r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*\Cache"],
        description="Edge cache",
        default_enabled=False,
    ),
    "browser_firefox": Target(
        name="browser_firefox",
        paths=[r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\cache2"],
        description="Firefox cache",
        default_enabled=False,
    ),
    "thumbnails": Target(
        name="thumbnails",
        paths=[r"%LOCALAPPDATA%\Microsoft\Windows\Explorer"],
        description="Thumbnail cache (thumbcache_*.db)",
        default_enabled=False,
    ),
    "logs": Target(
        name="logs",
        paths=[r"%WINDIR%\Logs", r"%WINDIR%\System32\LogFiles"],
        description="Windows system log files",
        default_enabled=False,
        requires_admin=True,
    ),
}


def resolve_targets(selector: str) -> list[Target]:
    """selector: 'all' (default-enabled targets only) or comma-separated target names."""
    if selector.strip().lower() == "all":
        return [t for t in TARGET_REGISTRY.values() if t.default_enabled]

    names = [n.strip() for n in selector.split(",") if n.strip()]
    unknown = [n for n in names if n not in TARGET_REGISTRY]
    if unknown:
        raise ValueError(f"Unknown target(s): {', '.join(unknown)}. "
                          f"Available: {', '.join(TARGET_REGISTRY)}")
    return [TARGET_REGISTRY[n] for n in names]
