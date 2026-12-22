"""An encrypted, authenticated channel.

Both sides make a fresh X25519 key for every connection, and the device signs
the exchange so a client can tell it apart from an impostor. Each record's
number is its AES-GCM nonce, so a repeated or reordered record fails to open.

This is a teaching version. A real product should use TLS 1.3.
"""

import hashlib

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import messages
from .errors import DeviceError, IntegrityError

LABEL = b"handshake-v1"


class Channel:
    def __init__(self, session_id: bytes, send_key: bytes, receive_key: bytes):
        self.session_id = session_id
        self._send, self._receive = AESGCM(send_key), AESGCM(receive_key)
        self.sent = self.received = 0

    def seal(self, data: bytes) -> bytes:
        record = self._send.encrypt(self.sent.to_bytes(12), data, None)
        self.sent += 1
        return record

    def open(self, record: bytes) -> bytes:
        try:
            data = self._receive.decrypt(self.received.to_bytes(12), record, None)
        except (InvalidTag, ValueError):
            raise IntegrityError("record failed its check") from None
        self.received += 1
        return data


def _derive(own: X25519PrivateKey, other: bytes, transcript: bytes) -> tuple[bytes, bytes, bytes]:
    session_id = hashlib.sha256(transcript).digest()
    shared = own.exchange(X25519PublicKey.from_public_bytes(other))
    keys = HKDF(hashes.SHA256(), 64, salt=session_id, info=LABEL).derive(shared)
    return session_id, keys[:32], keys[32:]


def device_handshake(identity: Ed25519PrivateKey, hello: bytes) -> tuple[Channel, bytes]:
    try:
        client_key = bytes.fromhex(messages.parse(hello)["client_key"])
        own = X25519PrivateKey.generate()
        device_key = own.public_key().public_bytes_raw()
        transcript = LABEL + client_key + device_key
        session_id, to_device, to_client = _derive(own, client_key, transcript)
    except (KeyError, TypeError, ValueError):
        raise DeviceError("bad handshake") from None
    reply = {"device_key": device_key.hex(), "signature": identity.sign(transcript).hex()}
    return Channel(session_id, to_client, to_device), messages.encode(reply)


class ClientHandshake:
    def __init__(self):
        self._own = X25519PrivateKey.generate()
        self._client_key = self._own.public_key().public_bytes_raw()
        self.hello = messages.encode({"client_key": self._client_key.hex()})

    def finish(self, reply: bytes, device_identity: bytes) -> Channel:
        message = messages.parse(reply)
        device_key = bytes.fromhex(message["device_key"])
        transcript = LABEL + self._client_key + device_key
        try:
            Ed25519PublicKey.from_public_bytes(device_identity).verify(
                bytes.fromhex(message["signature"]), transcript
            )
        except InvalidSignature:
            raise IntegrityError("this is not the expected device") from None
        session_id, to_device, to_client = _derive(self._own, device_key, transcript)
        return Channel(session_id, to_device, to_client)
