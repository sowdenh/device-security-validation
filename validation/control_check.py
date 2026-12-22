"""Checks the tests themselves: remove one control at a time, and see if they notice.

A test that still passes when the control it checks is gone proves nothing.
"""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Callable

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from device import audit, auth, channel, commands, controller, files, firmware, keystore, policy, server

ROOT = Path(__file__).parents[1]


@dataclass
class Removal:
    remove: Callable[[], None]
    noticed_by: str  # the test that has to fail


def put(owner, name, replacement):
    return lambda: setattr(owner, name, replacement)


def _open_without_checking(self, record):
    """Decrypt, but ignore the part of the record that proves it is genuine."""
    counter = self.received.to_bytes(12) + (2).to_bytes(4)
    self.received += 1
    decryptor = Cipher(algorithms.AES(self._receive_key), modes.CTR(counter)).decryptor()
    return decryptor.update(record[:-16])


def _remove_record_check():
    original = channel.Channel.__init__

    def remember_key(self, session_id, send_key, receive_key):
        original(self, session_id, send_key, receive_key)
        self._receive_key = receive_key

    channel.Channel.__init__ = remember_key
    channel.Channel.open = _open_without_checking


def _remove_rollback_check():
    original = firmware.check_package
    firmware.check_package = lambda package, vendor, minimum: original(package, vendor, 0)


def _remove_log_check():
    original = audit.AuditLog.load
    audit.AuditLog.load = lambda self, expected: original(self, expected) or True


REMOVALS = {
    "Password check": Removal(
        put(auth.Accounts, "check_login", lambda *_: None),
        "test_accounts.py::test_login_errors_do_not_reveal_accounts",
    ),
    "Account lockout": Removal(
        put(auth, "LOCKOUT_SECONDS", 0),
        "test_accounts.py::test_reconnecting_does_not_avoid_lockout",
    ),
    "Idle time limit": Removal(
        put(controller, "IDLE_SECONDS", float("inf")),
        "test_accounts.py::test_idle_session_expires",
    ),
    "Role permissions": Removal(
        put(policy, "allowed", lambda role, command: True),
        "test_accounts.py::test_every_role_against_every_command",
    ),
    "Disabled accounts": Removal(
        put(auth.Accounts, "role", lambda self, name: self._users[name]["role"]),
        "test_accounts.py::test_disabling_a_user_ends_their_access_at_once",
    ),
    "Command signatures": Removal(
        put(commands, "check_signature", lambda *_: None),
        "test_channel.py::test_wrong_signing_key_is_refused",
    ),
    "Record integrity check": Removal(
        _remove_record_check, "test_channel.py::test_any_flipped_bit_is_noticed"
    ),
    "Command value limits": Removal(
        put(commands, "azimuth", lambda args: args["degrees"]),
        "test_commands.py::test_azimuth_out_of_range",
    ),
    "Firmware signature": Removal(
        put(firmware, "check_package", lambda package, *_: package["version"]),
        "test_firmware.py::test_altered_update_is_refused",
    ),
    "Firmware rollback check": Removal(
        _remove_rollback_check, "test_firmware.py::test_older_firmware_is_refused"
    ),
    "Safe file replacement": Removal(
        put(controller, "write_atomically", lambda path, data: path.write_bytes(data)),
        "test_firmware.py::test_interrupted_update_keeps_old_firmware",
    ),
    "Key erasure on tamper": Removal(
        put(keystore.KeyStore, "erase", lambda self: None),
        "test_storage.py::test_opening_the_case_erases_keys",
    ),
    "Seal on stored settings": Removal(
        put(files, "seal", lambda *_: "0" * 64),
        "test_storage.py::test_edited_settings_lock_the_device",
    ),
    "Security log check": Removal(
        _remove_log_check, "test_storage.py::test_changed_log_is_noticed"
    ),
    "Intrusion alerts": Removal(
        put(audit.IntrusionMonitor, "refused", lambda self, now: False),
        "test_storage.py::test_burst_of_refusals_raises_an_alert",
    ),
    "Message size limit": Removal(
        put(server, "MAX_MESSAGE_BYTES", 2**32),
        "test_server.py::test_oversized_message_is_refused_before_reading_it",
    ),
}


def check(name: str) -> bool:
    """True if the test failed, as it should, with the control removed."""
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--tb=no", "-p", "no:cacheprovider",
         "tests/" + REMOVALS[name].noticed_by],
        cwd=ROOT,
        env={**os.environ, "REMOVE_CONTROL": name},
        capture_output=True,
        text=True,
    )
    # Exit code 1 means tests ran and some failed. Others mean pytest broke.
    if result.returncode not in (0, 1):
        raise RuntimeError(f"{name}: pytest did not run\n{result.stdout}{result.stderr}")
    return result.returncode == 1


def main() -> bool:
    with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
        noticed = dict(zip(REMOVALS, pool.map(check, REMOVALS)))
    evidence = {
        name: {"test": REMOVALS[name].noticed_by, "noticed": noticed[name]} for name in REMOVALS
    }
    path = ROOT / "evidence" / "control_check.json"
    path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    for name, seen in noticed.items():
        print(f"  {'noticed' if seen else 'MISSED ':8} {name}")
    return all(noticed.values())


if __name__ == "__main__":
    sys.exit(not main())
