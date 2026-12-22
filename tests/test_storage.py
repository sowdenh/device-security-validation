"""Keys, the tamper switch, stored settings, the security log and alerts."""

import json
import shutil

import pytest

from conftest import PASSWORD
from device import messages
from device.client import ConnectionClosed
from device.errors import DeviceError, DeviceUnavailable

covers, kind = pytest.mark.covers, pytest.mark.kind


@covers("SEC-16")
@kind("function")
def test_keys_are_encrypted_and_never_shown(bench):
    """No key appears in any stored file, printed object or log entry."""
    keys = bench.device.keys
    secrets = [keys._identity, keys._storage]
    log = messages.encode(bench.login("marcus").command("read_log"))
    everything = b"".join(p.read_bytes() for p in bench.folder.iterdir()) + log
    everything += repr(keys).encode() + repr(vars(bench.device)).encode()
    for secret in secrets:
        assert secret not in everything
        assert secret.hex().encode() not in everything
        assert repr(secret).encode() not in everything


@covers("SEC-16", "SEC-21")
@kind("negative")
def test_wrong_passphrase_locks_the_device(bench):
    """The wrong passphrase leaves the device locked, not partly working."""
    assert bench.restart("guess").mode == "locked"
    with pytest.raises(DeviceUnavailable):
        bench.device.connect()


@covers("SEC-17")
@kind("abuse")
def test_opening_the_case_erases_keys(bench):
    """Opening the case stops movement, ends sessions and erases the keys for good."""
    client = bench.login("olivia")
    client.command("set_azimuth", degrees=10)
    bench.device.open_case()
    assert bench.device.keys.erased and not bench.device.moving
    assert not (bench.folder / "keys.bin").exists()
    with pytest.raises(ConnectionClosed):
        client.command("status")
    with pytest.raises(DeviceUnavailable):
        bench.device.connect()
    assert bench.restart().mode == "locked"


@covers("SEC-21")
@kind("abuse")
def test_edited_settings_lock_the_device(bench):
    """Someone who edits stored settings to promote a user gets a locked device."""
    path = bench.folder / "state.json"
    stored = json.loads(path.read_text())
    stored["content"]["users"]["vera"]["role"] = "maintainer"
    path.write_text(json.dumps(stored))
    assert bench.restart().mode == "locked"


@covers("SEC-21")
@kind("fault")
@pytest.mark.parametrize("name", ["state.json", "keys.bin"])
@pytest.mark.parametrize("damage", ["empty", "cut short", "deleted"])
def test_damaged_settings_lock_the_device(bench, name, damage):
    """Damaged settings or keys never lead to a device that half works."""
    path = bench.folder / name
    if damage == "deleted":
        path.unlink()
    else:
        path.write_bytes(b"" if damage == "empty" else path.read_bytes()[:30])
    assert bench.restart().mode == "locked"


@covers("SEC-18")
@kind("function")
def test_security_events_are_logged(bench):
    """Logins, refusals and commands are all in the log, without passwords."""
    with pytest.raises(DeviceError):
        bench.client().login("olivia", "wrong-password", None)
    olivia = bench.login("olivia")
    olivia.command("stop")
    with pytest.raises(DeviceError):
        olivia.command("read_log")
    assert bench.events()[-4:] == ["login failed", "login", "stop", "not permitted"]
    text = (bench.folder / "audit.log").read_text()
    assert "wrong-password" not in text and PASSWORD not in text


def edit(lines):
    lines[1] = lines[1].replace(b"olivia", b"marcus")


def remove_middle(lines):
    del lines[1]


def swap_two(lines):
    lines[1], lines[2] = lines[2], lines[1]


def cut_end(lines):
    del lines[-1]


def remove_all(lines):
    lines.clear()


@covers("SEC-18")
@kind("abuse")
@pytest.mark.parametrize("change", [edit, remove_middle, swap_two, cut_end, remove_all])
def test_changed_log_is_noticed(bench, change):
    """Editing, removing or reordering entries raises an alert at the next start."""
    bench.login("olivia").command("stop")
    path = bench.folder / "audit.log"
    original = path.read_bytes()
    lines = original.splitlines(keepends=True)
    change(lines)
    assert b"".join(lines) != original
    path.write_bytes(b"".join(lines))
    assert "the security log was changed" in bench.restart().alerts


@covers("SEC-18")
@kind("fault")
def test_power_loss_while_logging_is_not_an_attack(bench):
    """A half-written last entry is dropped without raising a false alert."""
    with (bench.folder / "audit.log").open("ab") as file:
        file.write(b'{"number":1,"ti')
    assert bench.restart().alerts == []
    assert bench.restart().alerts == []


@covers("SEC-19")
@kind("boundary")
def test_burst_of_refusals_raises_an_alert(bench):
    """Four refusals in a minute stay quiet. The fifth raises an alert."""
    for count in range(1, 6):
        bench.device.connect().receive(b"junk")
        assert len(bench.device.alerts) == (count == 5)
    assert bench.login("vera").command("status")["alerts"]


@covers("SEC-19")
@kind("boundary")
def test_slow_refusals_do_not_raise_an_alert(bench):
    """Refusals spread out over time are treated as ordinary mistakes."""
    for _ in range(10):
        bench.device.connect().receive(b"junk")
        bench.time += 16
    assert bench.device.alerts == []


@covers("SEC-22")
@kind("abuse")
@pytest.mark.xfail(strict=True, reason="F-08: the log has no size limit")
def test_log_does_not_grow_forever(bench):
    """A flood of junk connections cannot fill the device's storage."""
    path = bench.folder / "audit.log"
    sizes = []
    for _ in range(3):
        for _ in range(500):
            bench.device.connect().receive(b"junk")
        sizes.append(path.stat().st_size)
    assert sizes[2] - sizes[1] < sizes[1] - sizes[0]


@covers("SEC-23")
@kind("abuse")
@pytest.mark.xfail(strict=True, reason="F-09: needs a counter in secure hardware")
def test_restoring_an_old_copy_is_noticed(bench, tmp_path):
    """Putting back a complete old copy of storage does not undo a disabled account."""
    shutil.copytree(bench.folder, tmp_path / "copy")
    bench.login("marcus").command("disable_user", user="olivia")
    shutil.rmtree(bench.folder)
    shutil.copytree(tmp_path / "copy", bench.folder)
    bench.restart()
    with pytest.raises((DeviceError, DeviceUnavailable)):
        bench.login("olivia")
