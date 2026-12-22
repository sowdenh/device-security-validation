"""Stored files that survive interrupted writes and reveal changes."""

import hashlib
import hmac
import os
from pathlib import Path

from . import messages
from .errors import DeviceError, IntegrityError


def write_atomically(path: Path, data: bytes) -> None:
    """Write to a spare file, then swap it in. A failure keeps the old file."""
    spare = path.with_suffix(".tmp")
    spare.write_bytes(data)
    os.replace(spare, path)


def seal(key: bytes, purpose: bytes, data: bytes) -> str:
    return hmac.new(key, purpose + b"\0" + data, hashlib.sha256).hexdigest()


def save_sealed(path: Path, key: bytes, content: dict) -> None:
    mark = seal(key, b"state", messages.encode(content))
    write_atomically(path, messages.encode({"content": content, "seal": mark}))


def load_sealed(path: Path, key: bytes) -> dict:
    try:
        stored = messages.parse(path.read_bytes())
        content, mark = stored["content"], stored["seal"]
        genuine = hmac.compare_digest(mark, seal(key, b"state", messages.encode(content)))
    except (DeviceError, KeyError, TypeError, OSError):
        genuine = False
    if not genuine:
        raise IntegrityError("stored settings were changed")
    return content
