"""Registry of cleanable targets, one set per OS. Paths use %VAR% / $VAR / ~ and may contain globs.

Targets that mean the same thing on both systems share a name (temp, browser_chrome, logs ...),
so `--target` and policy files work unchanged on either one.
"""
from dataclasses import dataclass, field

from yuma.platforms import IS_MAC


@dataclass
class Target:
    name: str
    paths: list[str]
    description: str
    default_enabled: bool = True
    requires_admin: bool = False
    literal: bool = False  # paths are exact filesystem paths: no %VAR% expansion, no globbing
    default_excludes: bool = True  # apply cleaner.DEFAULT_EXCLUDES on top of user excludes


WINDOWS_TARGETS: dict[str, Target] = {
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

MAC_TARGETS: dict[str, Target] = {
    "temp": Target(
        name="temp",
        paths=["$TMPDIR"],
        description="Your temp folder (macOS cleans the shared /private/tmp itself)",
    ),
    "browser_chrome": Target(
        name="browser_chrome",
        paths=["~/Library/Caches/Google/Chrome/*/Cache"],
        description="Chrome cache",
        default_enabled=False,
    ),
    "browser_edge": Target(
        name="browser_edge",
        paths=["~/Library/Caches/Microsoft Edge/*/Cache"],
        description="Edge cache",
        default_enabled=False,
    ),
    "browser_firefox": Target(
        name="browser_firefox",
        paths=["~/Library/Caches/Firefox/Profiles/*/cache2"],
        description="Firefox cache",
        default_enabled=False,
    ),
    "xcode": Target(
        name="xcode",
        paths=["~/Library/Developer/Xcode/DerivedData"],
        description="Xcode DerivedData (build output, rebuilt on the next build)",
        default_enabled=False,
    ),
    "logs": Target(
        name="logs",
        paths=["~/Library/Logs"],
        description="Your app log files",
        default_enabled=False,
    ),
}

TARGET_REGISTRY: dict[str, Target] = MAC_TARGETS if IS_MAC else WINDOWS_TARGETS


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
