"""Signed firmware packages. The "firmware" is only ever stored, never run."""

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .errors import DeviceError

LABEL = b"firmware-v1"
MAX_IMAGE_BYTES = 32 * 1024
MAX_VERSION = 2**32 - 1


def _signed_bytes(image: bytes, version: int) -> bytes:
    return LABEL + version.to_bytes(4) + hashlib.sha256(image).digest()


def make_package(vendor_key: Ed25519PrivateKey, image: bytes, version: int) -> dict:
    signature = vendor_key.sign(_signed_bytes(image, version))
    return {"version": version, "image": image.hex(), "signature": signature.hex()}


def check_package(package: object, vendor_public: bytes, minimum_version: int) -> int:
    """Return the version if the package is genuine, or refuse it."""
    try:
        version, image = package["version"], bytes.fromhex(package["image"])
        if type(version) is not int or not 1 <= version <= MAX_VERSION:
            raise ValueError
        if not 1 <= len(image) <= MAX_IMAGE_BYTES:
            raise ValueError
        Ed25519PublicKey.from_public_bytes(vendor_public).verify(
            bytes.fromhex(package["signature"]), _signed_bytes(image, version)
        )
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise DeviceError("firmware rejected") from None
    if version < minimum_version:  # genuine, but may have known holes
        raise DeviceError("firmware rejected")
    return version
