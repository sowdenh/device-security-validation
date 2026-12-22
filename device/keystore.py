"""The device's secret keys, encrypted whenever they are on disk.

The passphrase stands in for a secure hardware element, which is what a real
device would use to protect these keys.
"""

import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import IntegrityError
from .files import write_atomically

LABEL = b"keystore-v1"


def _wrapping_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(passphrase.encode())


class KeyStore:
    def __init__(self, path: Path, identity: bytes, storage: bytes):
        self._path = path
        self._identity = identity  # proves which device this is
        self._storage = storage  # detects changes to stored files

    def __repr__(self) -> str:
        return "KeyStore(<secret>)"

    @classmethod
    def create(cls, path: Path, passphrase: str) -> "KeyStore":
        store = cls(path, os.urandom(32), os.urandom(32))
        salt, nonce = os.urandom(16), os.urandom(12)
        secret = store._identity + store._storage
        sealed = AESGCM(_wrapping_key(passphrase, salt)).encrypt(nonce, secret, LABEL)
        write_atomically(path, salt + nonce + sealed)
        return store

    @classmethod
    def load(cls, path: Path, passphrase: str) -> "KeyStore":
        data = path.read_bytes()
        salt, nonce, sealed = data[:16], data[16:28], data[28:]
        try:
            secret = AESGCM(_wrapping_key(passphrase, salt)).decrypt(nonce, sealed, LABEL)
        except (InvalidTag, ValueError):
            raise IntegrityError("key file could not be opened") from None
        return cls(path, secret[:32], secret[32:])

    @property
    def erased(self) -> bool:
        return self._identity is None

    @property
    def identity(self) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(self._identity)

    @property
    def storage_key(self) -> bytes:
        return self._storage

    def erase(self) -> None:
        """Forget the keys and delete the file.

        Python cannot promise that no copy is left in memory. Real devices
        keep keys in hardware that can.
        """
        self._identity = self._storage = None
        self._path.unlink(missing_ok=True)
