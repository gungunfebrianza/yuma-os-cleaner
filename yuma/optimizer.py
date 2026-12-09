"""Read-only perf audit: startup items + services (Windows). Mutations are opt-in and confirmed."""
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _startup_hives():
    import winreg  # imported here: this module is loaded on macOS too

    return [(winreg.HKEY_CURRENT_USER, RUN_KEY, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, RUN_KEY, "HKLM")]


def list_startup_items() -> list[dict]:
    import winreg

    items = []
    for hive, subkey, hive_name in _startup_hives():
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
    import winreg

    hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    with winreg.OpenKey(hive, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        winreg.DeleteValue(key, name)
    return True


def list_services() -> list[dict]:
    import psutil  # imported here: psutil costs ~5 ms, and only `optimize` needs it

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
