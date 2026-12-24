"""Registry of cleanable targets, one set per OS. Paths use %VAR% / $VAR / ~ and may contain globs.

Targets that mean the same thing on both systems share a name (temp, browser_chrome, logs ...),
so `--target` and policy files work unchanged on either one.
"""
from dataclasses import dataclass

from yuma.platforms import IS_LINUX, IS_MAC


@dataclass
class Target:
    name: str
    paths: list[str]
    description: str
    default_enabled: bool = True
    requires_admin: bool = False
    literal: bool = False  # paths are exact filesystem paths: no %VAR% expansion, no globbing
    default_excludes: bool = True  # apply cleaner.DEFAULT_EXCLUDES on top of user excludes
    own_only: bool = False  # POSIX: leave other users' entries alone (a shared /tmp)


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
        paths=[r"%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db"],
        description="Thumbnail cache (thumbcache_*.db)",
        default_enabled=False,
    ),
    "cuda_cache": Target(
        name="cuda_cache",
        paths=[r"%APPDATA%\NVIDIA\ComputeCache"],
        description="CUDA JIT kernel cache (rebuilt by the driver on the next run)",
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
    "xcode_device_support": Target(
        name="xcode_device_support",
        paths=["~/Library/Developer/Xcode/iOS DeviceSupport", "~/Library/Developer/Xcode/watchOS DeviceSupport",
               "~/Library/Developer/Xcode/tvOS DeviceSupport", "~/Library/Developer/Xcode/visionOS DeviceSupport"],
        description="Debug symbols copied from each device and OS version (copied again when that device reconnects)",
        default_enabled=False,
    ),
    "simulator_caches": Target(
        name="simulator_caches",
        paths=["~/Library/Developer/CoreSimulator/Caches"],
        description="iOS simulator caches (dyld caches rebuilt when a simulator boots)",
        default_enabled=False,
    ),
    "logs": Target(
        name="logs",
        paths=["~/Library/Logs"],
        description="Your app log files",
        default_enabled=False,
    ),
}

LINUX_TARGETS: dict[str, Target] = {
    "temp": Target(
        name="temp",
        paths=["$TMPDIR"],  # /tmp when TMPDIR is unset (yuma.paths.expand_path)
        description="Your temp folder ($TMPDIR or /tmp; other users' files there are left alone)",
        own_only=True,
    ),
    "browser_chrome": Target(
        name="browser_chrome",
        paths=["~/.cache/google-chrome/*/Cache", "~/.cache/chromium/*/Cache"],
        description="Chrome / Chromium cache",
        default_enabled=False,
    ),
    "browser_edge": Target(
        name="browser_edge",
        paths=["~/.cache/microsoft-edge/*/Cache"],
        description="Edge cache",
        default_enabled=False,
    ),
    "browser_firefox": Target(
        name="browser_firefox",
        paths=["~/.cache/mozilla/firefox/*/cache2"],
        description="Firefox cache",
        default_enabled=False,
    ),
    "thumbnails": Target(
        name="thumbnails",
        paths=["~/.cache/thumbnails"],
        description="Thumbnail cache (regenerated by the file manager)",
        default_enabled=False,
    ),
    "logs": Target(
        name="logs",
        paths=["~/.local/state/*/log", "~/.local/state/*/logs"],
        description="Your app log files (journald and /var/log are left to the system)",
        default_enabled=False,
    ),
    # GPU machines (DGX Spark and friends): compiled-kernel caches, rebuilt on demand. The first
    # run after a clean compiles again (seconds to minutes); files a running job has open or
    # mapped are in use and stay.
    "cuda_cache": Target(
        name="cuda_cache",
        paths=["~/.nv/ComputeCache"],
        description="CUDA JIT kernel cache (rebuilt by the driver on the next run)",
        default_enabled=False,
    ),
    "triton_cache": Target(
        name="triton_cache",
        paths=["~/.triton/cache"],
        description="Triton / PyTorch compiled-kernel cache (rebuilt on the next run)",
        default_enabled=False,
    ),
}

TARGET_REGISTRY: dict[str, Target] = MAC_TARGETS if IS_MAC else LINUX_TARGETS if IS_LINUX else WINDOWS_TARGETS


def resolve_targets(selector: str) -> list[Target]:
    """selector: 'all' (default-enabled targets only) or comma-separated target names."""
    if selector.strip().lower() == "all":
        return [t for t in TARGET_REGISTRY.values() if t.default_enabled]

    names = list(dict.fromkeys(n.strip() for n in selector.split(",") if n.strip()))
    unknown = [n for n in names if n not in TARGET_REGISTRY]
    if unknown:
        raise ValueError(f"Unknown target(s): {', '.join(unknown)}. "
                          f"Available: {', '.join(TARGET_REGISTRY)}")
    return [TARGET_REGISTRY[n] for n in names]
