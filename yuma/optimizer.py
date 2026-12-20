"""Read-only perf audit: startup items + services (Windows).

Delegates startup enumeration and disabling to `yuma.startup` / `yuma.startup_ops` so disabled
entries respect Task Manager's StartupApproved flag and every mutation is logged and undoable
(never permanently deleting Run keys via winreg.DeleteValue).
"""
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def list_startup_items() -> list[dict]:
    """Enabled Run-key startup items (respecting StartupApproved), using the unified startup scanner."""
    try:
        from yuma.startup import WinBackend, scan

        items = scan(WinBackend(), deep=False)
        return [
            {"name": i.name, "command": i.command, "hive": "HKCU" if i.scope == "user" else "HKLM",
             "enabled": i.enabled, "key": i.key}
            for i in items if i.source == "run" and i.enabled
        ]
    except Exception:  # noqa: BLE001
        import winreg

        items = []
        for hive, subkey, hive_name in (
            (winreg.HKEY_CURRENT_USER, RUN_KEY, "HKCU"),
            (winreg.HKEY_LOCAL_MACHINE, RUN_KEY, "HKLM"),
        ):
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
    """Safely disables a Run-key entry through StartupApproved (reversible via `yuma startup undo`).
    HKLM requires admin. Returns True on success."""
    from yuma.startup import WinBackend, scan
    from yuma.startup_ops import toggle
    from yuma.store import Store

    scope = "user" if hive_name == "HKCU" else "machine"
    b = WinBackend()
    hits = [i for i in scan(b, deep=False) if i.source == "run" and i.scope == scope
            and i.name.lower() == name.lower()]
    if not hits:
        return False
    with Store() as store:
        res = toggle(store, b, hits[0], False, via="optimize")
    return res.ok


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
