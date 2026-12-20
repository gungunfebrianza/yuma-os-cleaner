"""Knowledge base for startup items: what an entry is, whether it is safe to turn off, and why.

Each rule is (glob, verdict, category, note). The glob is matched against the lowercase entry name
and against the target's file name without extension; first match wins. Extra rules can be added in
%LOCALAPPDATA%\\yuma\\startup_kb.json as [{"match": "...", "verdict": "...", "category": "...", "note": "..."}],
and they take priority over the built-in list.

verdict: keep (security, drivers, input: protected from toggling) | optional (safe to turn off) | unknown
"""
import fnmatch
import json

from yuma.paths import state_dir

KEEP, OPTIONAL, UNKNOWN = "keep", "optional", "unknown"

# (glob, verdict, category, note)
BUILTIN: list[tuple[str, str, str, str]] = [
    ("securityhealth*", KEEP, "security", "Windows Security tray icon"),
    ("windows security*", KEEP, "security", "Windows Security"),
    ("*msmpeng*", KEEP, "security", "Microsoft Defender engine"),
    ("*defender*", KEEP, "security", "Microsoft Defender"),
    ("avast*", KEEP, "security", "Third-party antivirus"),
    ("avg*", KEEP, "security", "Third-party antivirus"),
    ("mcafee*", KEEP, "security", "Third-party antivirus"),
    ("norton*", KEEP, "security", "Third-party antivirus"),
    ("kaspersky*", KEEP, "security", "Third-party antivirus"),
    ("bitdefender*", KEEP, "security", "Third-party antivirus"),
    ("eset*", KEEP, "security", "Third-party antivirus"),
    ("malwarebytes*", KEEP, "security", "Anti-malware"),
    ("rtkaud*", KEEP, "driver", "Realtek audio service"),
    ("realtek*", KEEP, "driver", "Realtek audio/network helper"),
    ("*hd audio*", KEEP, "driver", "Audio driver helper"),
    ("ctfmon*", KEEP, "input", "Text input / handwriting / IME"),
    ("synaptics*", KEEP, "input", "Touchpad driver"),
    ("*touchpad*", KEEP, "input", "Touchpad driver"),
    ("elantech*", KEEP, "input", "Touchpad driver"),
    ("yuma*", KEEP, "utility", "This tool"),
    ("onedrive*", OPTIONAL, "cloud", "OneDrive file sync; files stop syncing until you open it"),
    ("dropbox*", OPTIONAL, "cloud", "Dropbox file sync"),
    ("googledrive*", OPTIONAL, "cloud", "Google Drive sync"),
    ("box*sync*", OPTIONAL, "cloud", "Box sync"),
    ("microsoftedgeautolaunch*", OPTIONAL, "browser", "Edge preloads at sign-in so it opens faster"),
    ("msedge*", OPTIONAL, "browser", "Edge background helper"),
    ("googlechromeautolaunch*", OPTIONAL, "browser", "Chrome preloads at sign-in"),
    ("googleupdate*", OPTIONAL, "updater", "Google updater; Chrome still updates when opened"),
    ("adobe*update*", OPTIONAL, "updater", "Adobe updater"),
    ("adobearm*", OPTIONAL, "updater", "Adobe Reader updater"),
    ("adobegcinvoker*", OPTIONAL, "updater", "Adobe integrity check"),
    ("ccxprocess*", OPTIONAL, "updater", "Adobe Creative Cloud helper"),
    ("jusched*", OPTIONAL, "updater", "Java updater"),
    ("*updater*", OPTIONAL, "updater", "Background updater; the app updates when you open it"),
    ("*autoupdate*", OPTIONAL, "updater", "Background updater"),
    ("ccleaner*", OPTIONAL, "updater", "CCleaner monitor/updater"),
    ("teams*", OPTIONAL, "chat", "Microsoft Teams"),
    ("ms-teams*", OPTIONAL, "chat", "Microsoft Teams"),
    ("slack*", OPTIONAL, "chat", "Slack"),
    ("discord*", OPTIONAL, "chat", "Discord"),
    ("zoom*", OPTIONAL, "chat", "Zoom"),
    ("skype*", OPTIONAL, "chat", "Skype"),
    ("telegram*", OPTIONAL, "chat", "Telegram"),
    ("whatsapp*", OPTIONAL, "chat", "WhatsApp"),
    ("spotify*", OPTIONAL, "media", "Spotify"),
    ("itunes*", OPTIONAL, "media", "iTunes helper"),
    ("ipod*", OPTIONAL, "media", "iPod service"),
    ("applemobiledevice*", OPTIONAL, "media", "Apple device support"),
    ("steam*", OPTIONAL, "game", "Steam launcher"),
    ("epicgames*", OPTIONAL, "game", "Epic Games launcher"),
    ("battle.net*", OPTIONAL, "game", "Battle.net launcher"),
    ("ubisoft*", OPTIONAL, "game", "Ubisoft Connect"),
    ("uplay*", OPTIONAL, "game", "Ubisoft Connect"),
    ("riot*", OPTIONAL, "game", "Riot client"),
    ("gog*", OPTIONAL, "game", "GOG Galaxy"),
    ("origin*", OPTIONAL, "game", "EA/Origin launcher"),
    ("cortana*", OPTIONAL, "ms-app", "Cortana"),
    ("yourphone*", OPTIONAL, "ms-app", "Phone Link"),
    ("phoneexperiencehost*", OPTIONAL, "ms-app", "Phone Link"),
    ("officeclicktorun*", OPTIONAL, "office", "Office update/streaming service"),
    ("onenote*", OPTIONAL, "office", "OneNote tray helper"),
    ("*msoffice*", OPTIONAL, "office", "Office helper"),
    ("logi*", OPTIONAL, "vendor-util", "Logitech software; device works without it"),
    ("lghub*", OPTIONAL, "vendor-util", "Logitech G HUB"),
    ("razer*", OPTIONAL, "vendor-util", "Razer software; lighting/macros stop"),
    ("corsair*", OPTIONAL, "vendor-util", "Corsair software; lighting stops"),
    ("icue*", OPTIONAL, "vendor-util", "Corsair iCUE; lighting stops"),
    ("steelseries*", OPTIONAL, "vendor-util", "SteelSeries software"),
    ("nvbackend*", OPTIONAL, "vendor-util", "GeForce Experience"),
    ("nvidia*", OPTIONAL, "vendor-util", "NVIDIA helper"),
    ("radeon*", OPTIONAL, "vendor-util", "AMD software"),
    ("amd*", OPTIONAL, "vendor-util", "AMD software"),
    ("supportassist*", OPTIONAL, "vendor-util", "Dell SupportAssist"),
    ("hpsupport*", OPTIONAL, "vendor-util", "HP Support Assistant"),
    ("lenovovantage*", OPTIONAL, "vendor-util", "Lenovo Vantage"),
    ("armourycrate*", OPTIONAL, "vendor-util", "ASUS Armoury Crate"),
    ("asus*", OPTIONAL, "vendor-util", "ASUS helper"),
    ("powertoys*", OPTIONAL, "utility", "PowerToys; shortcuts stop until started"),
    ("autohotkey*", OPTIONAL, "utility", "AutoHotkey scripts; keep if you rely on them"),
    ("everything*", OPTIONAL, "utility", "Everything search index"),
    ("docker desktop*", OPTIONAL, "dev", "Docker Desktop"),
    ("vmware*", OPTIONAL, "dev", "VMware helper"),
    ("vboxsvc*", OPTIONAL, "dev", "VirtualBox service"),
    ("bonjour*", OPTIONAL, "utility", "Apple Bonjour"),
]

# Categories used by the built-in profiles.
PROFILE_DISABLES = {
    "gaming": {"updater", "cloud", "office", "media", "vendor-util", "ms-app", "browser"},
    "work": {"game", "media", "ms-app"},
}


_USER_KB_CACHE: tuple[str, float, list[tuple[str, str, str, str]]] | None = None


def _user_rules() -> list[tuple[str, str, str, str]]:
    """Cached by (path, mtime) so classify() doesn't re-read startup_kb.json 100x per scan."""
    global _USER_KB_CACHE
    path = state_dir() / "startup_kb.json"
    try:
        mtime = path.stat().st_mtime
    except OSError:
        _USER_KB_CACHE = None
        return []
    key = str(path)
    if _USER_KB_CACHE is not None and _USER_KB_CACHE[0] == key and _USER_KB_CACHE[1] == mtime:
        return _USER_KB_CACHE[2]
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        rules = [(str(r["match"]).lower(), r.get("verdict", UNKNOWN), r.get("category", "other"),
                  r.get("note", "")) for r in raw]
    except (OSError, ValueError, KeyError, TypeError):
        rules = []
    _USER_KB_CACHE = (key, mtime, rules)
    return rules


def classify(name: str, exe_stem: str = "") -> tuple[str, str, str]:
    """(verdict, category, note) for an entry, or ('unknown', 'other', '') when nothing matches."""
    names = [n for n in (name.lower(), exe_stem.lower()) if n]
    for glob, verdict, category, note in [*_user_rules(), *BUILTIN]:
        if any(fnmatch.fnmatchcase(n, glob) for n in names):
            return verdict, category, note
    return UNKNOWN, "other", ""
