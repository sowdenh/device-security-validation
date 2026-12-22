"""Who may do what. Anything not listed is refused."""

PERMISSIONS = {
    "viewer": {"status"},
    "operator": {"status", "set_azimuth", "set_speed", "stop"},
    "maintainer": {"status", "stop", "read_log", "disable_user", "update_firmware"},
}


def allowed(role: str | None, command: str) -> bool:
    return command in PERMISSIONS.get(role, set())
