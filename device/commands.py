"""Command signatures and limits on command values."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import messages
from .errors import DeviceError

LABEL = b"command-v1"
MIN_SPEED, MAX_SPEED = 0.1, 10.0  # degrees per second


def _signed_bytes(session_id: bytes, number: int, command: str, args: dict) -> bytes:
    """Tie a signature to one session and one place in it."""
    body = messages.encode({"command": command, "args": args})
    return LABEL + session_id + number.to_bytes(8) + body


def sign(key: Ed25519PrivateKey, session_id: bytes, number: int, command: str, args: dict) -> str:
    return key.sign(_signed_bytes(session_id, number, command, args)).hex()


def check_signature(
    public_key: bytes, signature: object, session_id: bytes, number: int, command: str, args: dict
) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signature), _signed_bytes(session_id, number, command, args)
        )
    except (InvalidSignature, TypeError, ValueError):
        raise DeviceError("bad signature") from None


def _number(args: dict, name: str) -> float:
    value = args.get(name)
    # bool counts as int in Python, and NaN passes every range check.
    if type(value) not in (int, float) or value != value:
        raise DeviceError(f"{name} must be a number")
    return value


def azimuth(args: dict) -> float:
    degrees = _number(args, "degrees")
    if degrees < 0 or degrees >= 360:
        raise DeviceError("degrees must be from 0 up to, not including, 360")
    return float(degrees)


def speed(args: dict) -> float:
    rate = _number(args, "degrees_per_second")
    if rate < MIN_SPEED or rate > MAX_SPEED:
        raise DeviceError(f"degrees_per_second must be from {MIN_SPEED} to {MAX_SPEED}")
    return float(rate)
