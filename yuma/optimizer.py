"""Read-only perf audit: startup items + services. Mutations are opt-in and confirmed."""
import winreg

import psutil

STARTUP_HIVES = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
]


def list_startup_items() -> list[dict]:
    items = []
    for hive, subkey, hive_name in STARTUP_HIVES:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                i = 0
                while True:
                    try:
                        name, command, _ = winreg.EnumValue(key, i)
                        items.append({"name": name, "command": command, "hive": hive_name})
                        i += 1
                    except OSError:
                        break
        except FileNotFoundError:
            continue
    return items


def disable_startup_item(name: str, hive_name: str) -> bool:
    """Deletes a Run-key value. HKLM requires admin. Returns True on success."""
    hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    subkey = r"Software\Microsoft\Windows\CurrentVersion\Run"
    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.DeleteValue(key, name)
    return True


def list_services() -> list[dict]:
    services = []
    for svc in psutil.win_service_iter():
        try:
            info = svc.as_dict()
            services.append({
                "name": info.get("name"),
                "display_name": info.get("display_name"),
                "status": info.get("status"),
                "start_type": info.get("start_type"),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return services
