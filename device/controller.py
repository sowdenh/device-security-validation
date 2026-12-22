"""The device itself: start-up checks, connections and commands."""

import threading
import time
from collections.abc import Callable
from pathlib import Path

from . import commands, firmware, messages, policy
from .audit import AuditLog, IntrusionMonitor
from .auth import LOGIN_FAILED, MAX_FAILURES, Accounts
from .channel import device_handshake
from .errors import DeviceError, DeviceUnavailable, IntegrityError
from .files import load_sealed, save_sealed, write_atomically
from .keystore import KeyStore

IDLE_SECONDS = 300
MAX_MESSAGE_BYTES = 100_000

OPERATIONAL = "operational"
RECOVERY = "recovery"  # firmware failed its check: only status and update work
LOCKED = "locked"  # settings or keys failed their check: nothing works
TAMPERED = "tampered"  # the case was opened: the keys are gone


def provision(
    folder: Path, passphrase: str, vendor_public: bytes, package: dict, users: list[tuple]
) -> bytes:
    """Factory set-up. Returns the device's public identity for clients to pin."""
    folder.mkdir(parents=True, exist_ok=True)
    keys = KeyStore.create(folder / "keys.bin", passphrase)
    version = firmware.check_package(package, vendor_public, 1)
    state = {
        "vendor_public": vendor_public.hex(),
        "minimum_version": version,
        "log_count": 0,
        "users": {},
    }
    accounts = Accounts(state["users"])
    for name, password, role, signing_key in users:
        accounts.add(name, password, role, signing_key)
    write_atomically(folder / "firmware.json", messages.encode(package))
    save_sealed(folder / "state.json", keys.storage_key, state)
    return keys.identity.public_key().public_bytes_raw()


class Device:
    def __init__(self, folder: Path, passphrase: str, clock: Callable[[], float] = time.time):
        self._folder, self.clock = folder, clock
        self._lock = threading.RLock()
        self.azimuth, self.speed, self.moving = 0.0, 1.0, False
        self.alerts: list[str] = []
        self.firmware_version = None
        self._monitor = IntrusionMonitor()
        self._start(passphrase)

    def _start(self, passphrase: str) -> None:
        try:
            self.keys = KeyStore.load(self._folder / "keys.bin", passphrase)
            self._state = load_sealed(self._folder / "state.json", self.keys.storage_key)
        except (IntegrityError, OSError):
            self.mode = LOCKED
            return
        self.accounts = Accounts(self._state["users"])
        self._log = AuditLog(self._folder / "audit.log", self.keys.storage_key)
        if not self._log.load(self._state["log_count"]):
            self._log.set_aside()
            self._alert("the security log was changed")
        try:
            package = messages.parse((self._folder / "firmware.json").read_bytes())
            self.firmware_version = self._check_firmware(package)
            self.mode = OPERATIONAL
        except (DeviceError, OSError):
            self.mode = RECOVERY
            self._alert("firmware failed its start-up check")
        self.record("started", self.mode)

    def _check_firmware(self, package: object) -> int:
        vendor = bytes.fromhex(self._state["vendor_public"])
        return firmware.check_package(package, vendor, self._state["minimum_version"])

    # Records and alerts

    def record(self, event: str, detail: str = "") -> None:
        self._log.add(self.clock(), event, detail)
        self._state["log_count"] = self._log.count
        self.save()

    def save(self) -> None:
        save_sealed(self._folder / "state.json", self.keys.storage_key, self._state)

    def _alert(self, text: str) -> None:
        self.alerts.append(text)
        self.record("alert", text)

    def refused(self, event: str, detail: str = "") -> None:
        self.record(event, detail)
        if self._monitor.refused(self.clock()):
            self._alert("many refused requests in a short time")

    # Physical events

    def open_case(self) -> None:
        """What the tamper switch does when someone opens the case."""
        with self._lock:
            if self.mode in (LOCKED, TAMPERED):
                return
            self.record("case opened")
            self.moving = False
            self.mode = TAMPERED
            self.keys.erase()

    # Connections

    def connect(self) -> "Connection":
        if self.mode in (LOCKED, TAMPERED):
            raise DeviceUnavailable(self.mode)
        return Connection(self, self._lock)

    # Commands

    def run(self, command: str, args: dict) -> dict:
        if self.mode == RECOVERY and command not in ("status", "update_firmware"):
            raise DeviceError("the device is in recovery mode")
        return getattr(self, "_do_" + command)(args)

    def _do_status(self, args: dict) -> dict:
        return {
            "mode": self.mode,
            "azimuth": self.azimuth,
            "speed": self.speed,
            "moving": self.moving,
            "firmware_version": self.firmware_version,
            "alerts": self.alerts,
        }

    def _do_set_azimuth(self, args: dict) -> dict:
        self.azimuth, self.moving = commands.azimuth(args), True
        return {"azimuth": self.azimuth}

    def _do_set_speed(self, args: dict) -> dict:
        self.speed = commands.speed(args)
        return {"speed": self.speed}

    def _do_stop(self, args: dict) -> dict:
        self.moving = False
        return {}

    def _do_read_log(self, args: dict) -> dict:
        return {"entries": self._log.recent()}

    def _do_disable_user(self, args: dict) -> dict:
        name = args.get("user")
        if not isinstance(name, str):
            raise DeviceError("user must be text")
        self.accounts.disable(name)
        return {}

    def _do_update_firmware(self, args: dict) -> dict:
        package = args.get("package")
        try:
            version = self._check_firmware(package)
        except DeviceError:
            self.refused("firmware refused")
            raise
        try:
            write_atomically(self._folder / "firmware.json", messages.encode(package))
        except OSError:
            raise DeviceError("the update could not be saved") from None
        # Raised only after the new firmware is safely stored.
        self._state["minimum_version"] = version
        self.firmware_version, self.mode = version, OPERATIONAL
        return {"firmware_version": version}


class Connection:
    """One client's conversation. `receive` returns a reply, or None to hang up."""

    def __init__(self, device: Device, lock: threading.RLock):
        self._device, self._lock = device, lock
        self._channel = None
        self._user = self._role = None
        self._failures = 0
        self._last_active = device.clock()
        self.closed = False

    def receive(self, data: bytes) -> bytes | None:
        with self._lock:
            if self.closed or self._device.mode in (LOCKED, TAMPERED):
                return self._hang_up()
            if len(data) > MAX_MESSAGE_BYTES:
                self._device.refused("message too long")
                return self._hang_up()
            if self._channel is None:
                return self._handshake(data)
            return self._record(data)

    def _hang_up(self) -> None:
        self.closed = True
        self._user = self._channel = None

    def _handshake(self, data: bytes) -> bytes | None:
        try:
            self._channel, reply = device_handshake(self._device.keys.identity, data)
        except DeviceError:
            self._device.refused("bad handshake")
            return self._hang_up()
        return reply

    def _record(self, data: bytes) -> bytes | None:
        number = self._channel.received
        try:
            plain = self._channel.open(data)
        except IntegrityError:
            self._device.refused("bad record")
            return self._hang_up()
        try:
            result = self._request(number, messages.parse(plain))
            reply = {"ok": True, "result": result}
        except DeviceError as error:
            reply = {"ok": False, "error": str(error)}
        return self._channel.seal(messages.encode(reply))

    def _request(self, number: int, message: dict) -> dict:
        now, device = self._device.clock(), self._device
        if self._user and now - self._last_active > IDLE_SECONDS:
            device.record("session expired", self._user)
            self._user = None
        self._last_active = now

        command, args = message.get("command"), message.get("args")
        if not isinstance(command, str) or not isinstance(args, dict):
            raise DeviceError("malformed message")
        if command == "login":
            return self._login(args)
        if self._user is None:
            device.refused("not logged in")
            raise DeviceError("log in first")
        try:
            commands.check_signature(
                device.accounts.signing_key(self._user),
                message.get("signature"),
                self._channel.session_id,
                number,
                command,
                args,
            )
        except DeviceError:
            device.refused("bad signature", self._user)
            raise
        if not policy.allowed(self._role, command):
            device.refused("not permitted", self._user)
            raise DeviceError("not permitted")
        result = device.run(command, args)
        if command != "status":
            device.record(command, self._user)
        return result

    def _login(self, args: dict) -> dict:
        self._user = None
        name, password = args.get("user"), args.get("password")
        if not isinstance(name, str) or not isinstance(password, str):
            raise DeviceError("malformed message")
        try:
            if self._failures >= MAX_FAILURES:
                raise DeviceError(LOGIN_FAILED)
            self._device.accounts.check_login(name, password)
        except DeviceError:
            self._failures += 1
            self._device.refused("login failed")
            raise
        self._failures = 0
        self._user, self._role = name, self._device.accounts.role(name)
        self._device.record("login", name)
        return {"role": self._role}
