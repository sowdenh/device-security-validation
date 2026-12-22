"""Start-up checks and firmware updates."""

import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from device.errors import DeviceError
from device.firmware import MAX_IMAGE_BYTES, make_package

covers, kind = pytest.mark.covers, pytest.mark.kind


@covers("SEC-13")
@kind("function")
def test_genuine_update_is_installed(bench):
    """A newer package signed by the vendor installs and survives a restart."""
    bench.login("marcus").command("update_firmware", package=bench.package(6))
    device = bench.restart()
    assert (device.mode, device.firmware_version) == ("operational", 6)


@covers("SEC-13")
@kind("negative")
@pytest.mark.parametrize("change", ["other signer", "image", "version", "signature", "missing", "text"])
def test_altered_update_is_refused(bench, change):
    """A package that was changed or signed by anyone else is refused."""
    package = bench.package(6)
    if change == "other signer":
        package = bench.package(6, Ed25519PrivateKey.generate())
    elif change == "image":
        package["image"] = "00" + package["image"][2:]
    elif change == "version":
        package["version"] = 7
    elif change == "signature":
        package["signature"] = "00" * 64
    elif change == "missing":
        del package["signature"]
    else:
        package = "firmware"
    with pytest.raises(DeviceError, match="firmware rejected"):
        bench.login("marcus").command("update_firmware", package=package)
    assert bench.restart().firmware_version == 5


@covers("SEC-13")
@kind("boundary")
@pytest.mark.parametrize("size, accepted", [(0, False), (1, True), (MAX_IMAGE_BYTES, True), (MAX_IMAGE_BYTES + 1, False)])
def test_image_size_limits(bench, size, accepted):
    """Images from 1 byte to 32 KB are accepted, even when signed."""
    package = make_package(bench.vendor, b"x" * size, 6)
    client = bench.login("marcus")
    if accepted:
        client.command("update_firmware", package=package)
    else:
        with pytest.raises(DeviceError):
            client.command("update_firmware", package=package)


@covers("SEC-13")
@kind("fault")
@pytest.mark.parametrize("damage", ["altered", "cut short", "deleted"])
def test_damaged_firmware_starts_in_recovery(bench, damage):
    """Damaged stored firmware is not used, and a good update repairs the device."""
    path = bench.folder / "firmware.json"
    if damage == "altered":
        package = json.loads(path.read_text())
        package["image"] = "00" + package["image"][2:]
        path.write_text(json.dumps(package))
    elif damage == "cut short":
        path.write_bytes(path.read_bytes()[:40])
    else:
        path.unlink()
    assert bench.restart().mode == "recovery"
    with pytest.raises(DeviceError, match="recovery"):
        bench.login("olivia").command("set_azimuth", degrees=10)
    bench.login("marcus").command("update_firmware", package=bench.package(6))
    assert bench.device.mode == "operational"


@covers("SEC-14")
@kind("abuse")
def test_older_firmware_is_refused(bench):
    """Genuine but older firmware, which may have known holes, is refused."""
    with pytest.raises(DeviceError, match="firmware rejected"):
        bench.login("marcus").command("update_firmware", package=bench.package(4))
    assert bench.device.firmware_version == 5


@covers("SEC-14")
@kind("abuse")
def test_older_firmware_copied_into_storage_is_refused(bench):
    """Copying old genuine firmware straight into storage leads to recovery mode."""
    (bench.folder / "firmware.json").write_text(json.dumps(bench.package(4)))
    assert bench.restart().mode == "recovery"


@covers("SEC-14")
@kind("boundary")
def test_same_version_can_be_reinstalled(bench):
    """The current version is allowed, so a repair does not need a new release."""
    result = bench.login("marcus").command("update_firmware", package=bench.package(5))
    assert result == {"firmware_version": 5}


@covers("SEC-15")
@kind("fault")
@pytest.mark.parametrize("step", ["write", "swap"])
def test_interrupted_update_keeps_old_firmware(bench, monkeypatch, step):
    """If saving fails partway, the device still runs and restarts on the old version."""
    client = bench.login("marcus")
    real_replace, real_write = os.replace, type(bench.folder).write_bytes

    def broken_replace(source, target):
        if "firmware" in str(target):
            raise OSError("power lost")
        real_replace(source, target)

    def broken_write(path, data):
        if "firmware" in path.name:
            real_write(path, data[: len(data) // 2])
            raise OSError("power lost")
        return real_write(path, data)

    with monkeypatch.context() as patch:
        if step == "swap":
            patch.setattr(os, "replace", broken_replace)
        else:
            patch.setattr(type(bench.folder), "write_bytes", broken_write)
        with pytest.raises(DeviceError, match="could not be saved"):
            client.command("update_firmware", package=bench.package(6))
    assert bench.device.firmware_version == 5
    device = bench.restart()
    assert (device.mode, device.firmware_version) == ("operational", 5)
