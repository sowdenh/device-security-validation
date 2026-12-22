"""User accounts: passwords, lockout and signing keys."""

import hashlib
import hmac
import os

from .errors import DeviceError

MIN_PASSWORD_LENGTH = 12
MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
LOGIN_FAILED = "login failed"  # one message for every cause


def hash_password(password: str, salt: bytes) -> str:
    # "surrogatepass" because JSON text can hold half a character, which
    # ordinary encoding refuses.
    data = password.encode("utf-8", "surrogatepass")
    return hashlib.scrypt(data, salt=salt, n=2**14, r=8, p=1).hex()


class Accounts:
    """Works directly on the `users` dictionary in the device's stored state."""

    def __init__(self, users: dict):
        self._users = users

    def add(self, name: str, password: str, role: str, signing_key: bytes) -> None:
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"password needs at least {MIN_PASSWORD_LENGTH} characters")
        salt = os.urandom(16)
        self._users[name] = {
            "salt": salt.hex(),
            "password_hash": hash_password(password, salt),
            "role": role,
            "signing_key": signing_key.hex(),
            "enabled": True,
            "failures": 0,
            "locked_until": 0,
        }

    def check_login(self, name: str, password: str, now: float) -> None:
        user = self._users.get(name)
        # Hash even for unknown or locked names, so the reply takes about as long.
        salt = bytes.fromhex(user["salt"]) if user else bytes(16)
        expected = user["password_hash"] if user else ""
        matches = hmac.compare_digest(hash_password(password, salt), expected)
        if user and now >= user["locked_until"]:
            if matches and user["enabled"]:
                user["failures"] = 0
                return
            user["failures"] += 1
            if user["failures"] >= MAX_FAILURES:
                user["failures"], user["locked_until"] = 0, now + LOCKOUT_SECONDS
        raise DeviceError(LOGIN_FAILED)

    def role(self, name: str) -> str | None:
        """The user's role right now, or None if the account is disabled."""
        user = self._users[name]
        return user["role"] if user["enabled"] else None

    def signing_key(self, name: str) -> bytes:
        return bytes.fromhex(self._users[name]["signing_key"])

    def disable(self, name: str) -> None:
        if name not in self._users:
            raise DeviceError("no such user")
        self._users[name]["enabled"] = False
