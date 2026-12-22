"""Turning untrusted bytes into dictionaries, and dictionaries into bytes."""

import json

from .errors import DeviceError


def parse(data: bytes) -> dict:
    try:
        message = json.loads(data)
    except ValueError:
        raise DeviceError("malformed message") from None
    if not isinstance(message, dict):
        raise DeviceError("malformed message")
    return message


def encode(message: dict) -> bytes:
    """One fixed byte form for each message, so signatures always match."""
    return json.dumps(message, sort_keys=True, separators=(",", ":")).encode()
