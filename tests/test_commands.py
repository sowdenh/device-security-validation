"""Command values and malformed input."""

import random

import pytest

from device import messages
from device.controller import MAX_MESSAGE_BYTES
from device.errors import DeviceError

covers, kind = pytest.mark.covers, pytest.mark.kind


@covers("SEC-11")
@kind("boundary")
@pytest.mark.parametrize("degrees", [0, 0.001, 180, 359.999])
def test_azimuth_accepted(bench, degrees):
    """Values inside the limits are accepted."""
    assert bench.login("olivia").command("set_azimuth", degrees=degrees) == {"azimuth": degrees}


@covers("SEC-11")
@kind("boundary")
@pytest.mark.parametrize("degrees", [-0.001, 360, 1e308, 10**400])
def test_azimuth_out_of_range(bench, degrees):
    """Values just outside the limits, and far outside, are refused."""
    with pytest.raises(DeviceError, match="degrees must be from"):
        bench.login("olivia").command("set_azimuth", degrees=degrees)


@covers("SEC-11")
@kind("negative")
@pytest.mark.parametrize(
    "degrees", [float("nan"), float("inf"), float("-inf"), True, "90", None, [90]], ids=str
)
def test_azimuth_not_a_real_number(bench, degrees):
    """Not-a-number, infinity, true/false, text and lists never move the device."""
    with pytest.raises(DeviceError):
        bench.login("olivia").command("set_azimuth", degrees=degrees)
    assert bench.device.azimuth == 0 and not bench.device.moving


@covers("SEC-11")
@kind("boundary")
@pytest.mark.parametrize("speed, accepted", [(0.099, False), (0.1, True), (10, True), (10.001, False)])
def test_speed_limits(bench, speed, accepted):
    """Speed is accepted from 0.1 to 10 and refused just outside."""
    client = bench.login("olivia")
    if accepted:
        client.command("set_speed", degrees_per_second=speed)
    else:
        with pytest.raises(DeviceError):
            client.command("set_speed", degrees_per_second=speed)


BAD_MESSAGES = {
    "empty": b"",
    "not json": b"\xff\xfe\x00",
    "a list": b"[]",
    "no command": b"{}",
    "command is a number": b'{"command":1,"args":{}}',
    "args is a list": b'{"command":"stop","args":[]}',
    "login without a name": b'{"command":"login","args":{}}',
    "name is a list": b'{"command":"login","args":{"user":[],"password":"x"}}',
    "half a character": b'{"command":"login","args":{"user":"olivia","password":"\\ud800"}}',
    "deeply nested": b"[" * 50_000 + b"]" * 50_000,
}


@covers("SEC-12")
@kind("negative")
@pytest.mark.parametrize("plain", BAD_MESSAGES.values(), ids=BAD_MESSAGES.keys())
def test_malformed_request_is_refused_cleanly(bench, plain):
    """A malformed request gets an error reply, and the connection still works."""
    client = bench.client()
    with pytest.raises(DeviceError):
        client.send_raw(plain[: MAX_MESSAGE_BYTES - 16])
    client.login("olivia", "correct-horse-battery", bench.keys["olivia"])


@covers("SEC-12")
@kind("negative")
@pytest.mark.parametrize(
    "hello", [b"", b"{}", b'{"client_key":5}', b'{"client_key":"abcd"}', b"[" * 90_000], ids=range(5)
)
def test_malformed_handshake_is_refused_cleanly(bench, hello):
    """A malformed first message makes the device hang up without failing."""
    assert bench.device.connect().receive(hello) is None
    bench.login("olivia")


@covers("SEC-12")
@kind("boundary")
@pytest.mark.parametrize("depth", [100, 500, 900, 1000, 2000, 5000, 10_000, 45_000])
def test_nested_arguments_never_crash_the_device(bench, depth):
    """Arguments nested to any depth get an error reply, not a failure."""
    client = bench.login("olivia")
    nested = b"[" * depth + b"]" * depth
    with pytest.raises(DeviceError):
        client.send_raw(b'{"command":"stop","signature":"%s","args":{"x":%s}}' % (b"00" * 64, nested))


@covers("SEC-12")
@kind("abuse")
def test_random_messages_never_crash_the_device(bench):
    """2,000 randomly damaged requests (fixed seed) get a reply every time."""
    chance = random.Random(20261222)
    pieces = [b"{", b"}", b"[", b'"', b":", b",", b"null", b"NaN", b"-1", b"1e999", b"\\ud800"]
    client = bench.login("olivia")
    for _ in range(2000):
        plain = bytearray(messages.encode({"command": "stop", "args": {}, "signature": "00"}))
        for _ in range(chance.randint(1, 6)):
            start = chance.randrange(len(plain))
            plain[start : start + chance.randint(0, 4)] = chance.choice(pieces)
        with pytest.raises(DeviceError):
            client.send_raw(bytes(plain))
    assert client.command("status")["mode"] == "operational"
