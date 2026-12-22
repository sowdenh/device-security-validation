"""A client for the device. `exchange` sends bytes and returns the reply."""

from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import commands, messages
from .channel import ClientHandshake
from .errors import DeviceError


class ConnectionClosed(Exception):
    pass


class Client:
    def __init__(self, exchange: Callable[[bytes], bytes | None], device_identity: bytes):
        self._exchange = exchange
        self.signing_key: Ed25519PrivateKey | None = None
        handshake = ClientHandshake()
        self.channel = handshake.finish(self._deliver(handshake.hello), device_identity)

    def _deliver(self, data: bytes) -> bytes:
        reply = self._exchange(data)
        if reply is None:
            raise ConnectionClosed
        return reply

    def send(self, message: dict) -> dict:
        """Send any message, valid or not, and return the result."""
        return self.send_raw(messages.encode(message))

    def send_raw(self, plain: bytes) -> dict:
        reply = messages.parse(self.channel.open(self._deliver(self.channel.seal(plain))))
        if not reply["ok"]:
            raise DeviceError(reply["error"])
        return reply["result"]

    def login(self, user: str, password: str, signing_key: Ed25519PrivateKey) -> dict:
        self.signing_key = signing_key
        return self.send({"command": "login", "args": {"user": user, "password": password}})

    def command(self, command: str, **args) -> dict:
        signature = commands.sign(
            self.signing_key, self.channel.session_id, self.channel.sent, command, args
        )
        return self.send({"command": command, "args": args, "signature": signature})
