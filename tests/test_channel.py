"""The encrypted channel and command signatures."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from conftest import PASSWORD
from device import commands, messages
from device.client import Client, ConnectionClosed
from device.errors import DeviceError, IntegrityError

covers, kind = pytest.mark.covers, pytest.mark.kind


class Wiretap:
    """Sits between a client and the device and sees every byte."""

    def __init__(self, bench):
        self.receive = bench.device.connect().receive
        self.seen = []

    def __call__(self, data):
        reply = self.receive(data)
        self.seen += [data, reply]
        return reply


@covers("SEC-08")
@kind("negative")
def test_wrong_signing_key_is_refused(bench):
    """A stolen password is not enough: commands also need the user's key."""
    client = bench.client()
    client.login("olivia", PASSWORD, Ed25519PrivateKey.generate())
    with pytest.raises(DeviceError, match="bad signature"):
        client.command("set_azimuth", degrees=10)


@covers("SEC-08")
@kind("negative")
@pytest.mark.parametrize("signature", [None, "", "zz", 7, [], "00" * 64])
def test_missing_or_garbled_signature_is_refused(bench, signature):
    """A command without a usable signature is refused."""
    client = bench.login("olivia")
    with pytest.raises(DeviceError, match="bad signature"):
        client.send({"command": "stop", "args": {}, "signature": signature})


@covers("SEC-08")
@kind("abuse")
def test_signature_does_not_fit_another_command(bench):
    """A signature for 10 degrees cannot be reused for 200 degrees."""
    client = bench.login("olivia")
    signature = commands.sign(
        client.signing_key, client.channel.session_id, client.channel.sent, "set_azimuth", {"degrees": 10}
    )
    with pytest.raises(DeviceError, match="bad signature"):
        client.send({"command": "set_azimuth", "args": {"degrees": 200}, "signature": signature})


@covers("SEC-08")
@kind("abuse")
def test_signature_cannot_be_used_twice(bench):
    """A signed command is refused later in its session and in another session."""
    first, second = bench.login("olivia"), bench.login("olivia")
    signature = commands.sign(
        first.signing_key, first.channel.session_id, first.channel.sent, "stop", {}
    )
    message = {"command": "stop", "args": {}, "signature": signature}
    first.send(message)
    for client in (first, second):
        with pytest.raises(DeviceError, match="bad signature"):
            client.send(message)


@covers("SEC-09")
@kind("abuse")
def test_wiretap_sees_no_secrets(bench):
    """Captured traffic contains no name, password, command or value."""
    tap = Wiretap(bench)
    client = Client(tap, bench.identity)
    client.login("olivia", PASSWORD, bench.keys["olivia"])
    client.command("set_azimuth", degrees=123.25)
    captured = b"".join(tap.seen)
    for secret in (b"olivia", PASSWORD.encode(), b"set_azimuth", b"123.25"):
        assert secret not in captured


@covers("SEC-09")
@kind("fault")
def test_any_flipped_bit_is_noticed(bench):
    """Flipping one bit in any byte of a record makes the device hang up."""
    length = len(bench.client().channel.seal(b'{"command":"x"}'))
    for position in range(length):
        client = bench.client()
        record = bytearray(client.channel.seal(b'{"command":"x"}'))
        record[position] ^= 1
        with pytest.raises(ConnectionClosed):
            client._deliver(bytes(record))


@covers("SEC-09")
@kind("abuse")
def test_replayed_record_is_refused(bench):
    """Sending a captured record again makes the device hang up."""
    client = bench.login("olivia")
    record = client.channel.seal(b'{"command":"x","args":{}}')
    client._deliver(record)
    with pytest.raises(ConnectionClosed):
        client._deliver(record)
    with pytest.raises(ConnectionClosed):
        client.command("status")


@covers("SEC-09")
@kind("fault")
def test_lost_record_is_noticed(bench):
    """If one record goes missing, the next one is refused."""
    client = bench.login("olivia")
    client.channel.seal(b"this one never arrives")
    with pytest.raises(ConnectionClosed):
        client.command("status")


@covers("SEC-10")
@kind("abuse")
def test_impostor_device_is_noticed(bench):
    """A client refuses a device that cannot prove the identity it expects."""
    expected = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(IntegrityError):
        Client(bench.device.connect().receive, expected)


@covers("SEC-10")
@kind("abuse")
def test_swapped_key_in_handshake_is_noticed(bench):
    """Someone in the middle cannot swap in their own key."""

    def swap(data):
        reply = messages.parse(bench.device.connect().receive(data))
        reply["device_key"] = "11" * 32
        return messages.encode(reply)

    with pytest.raises(IntegrityError):
        Client(swap, bench.identity)


@covers("SEC-10")
@kind("abuse")
def test_weak_client_key_is_refused(bench):
    """An all-zero key, which would make the shared secret predictable, is refused."""
    hello = messages.encode({"client_key": "00" * 32})
    assert bench.device.connect().receive(hello) is None
