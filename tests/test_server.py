"""The attack surface: what the running device exposes on the network."""

import socket
import threading

import pytest

from device.client import Client
from device.controller import MAX_MESSAGE_BYTES
from device.server import HOST, MAX_CONNECTIONS, DeviceServer, dial

covers, kind = pytest.mark.covers, pytest.mark.kind


@pytest.fixture
def port(bench):
    with DeviceServer(bench.device, timeout_seconds=1) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server.server_address[1]
        server.shutdown()


def log_in(bench, port):
    connection, exchange = dial(port)
    client = Client(exchange, bench.identity)
    client.login("olivia", "correct-horse-battery", bench.keys["olivia"])
    return connection, client


def hung_up(connection):
    try:
        return connection.recv(1) == b""
    except ConnectionError:
        return True


@covers("SEC-20")
@kind("function")
def test_works_over_a_real_connection(bench, port):
    """A client can log in and send commands over TCP."""
    connection, client = log_in(bench, port)
    with connection:
        assert client.command("set_azimuth", degrees=45) == {"azimuth": 45}


@covers("SEC-20")
@kind("negative")
def test_listens_on_this_computer_only(bench, port):
    """The server is bound to 127.0.0.1, so other computers cannot reach it."""
    assert HOST == "127.0.0.1"
    with DeviceServer(bench.device) as server:
        assert server.socket.getsockname()[0] == "127.0.0.1"


@covers("SEC-20")
@kind("boundary")
def test_oversized_message_is_refused_before_reading_it(bench, port):
    """A length over the limit ends the connection straight away."""
    with socket.create_connection((HOST, port), timeout=10) as connection:
        connection.settimeout(0.5)  # less than the server's own time limit
        connection.sendall((MAX_MESSAGE_BYTES + 1).to_bytes(4))
        assert hung_up(connection)


@covers("SEC-18")
@kind("abuse")
def test_oversized_messages_are_logged(bench, port):
    """Scanners send bytes that look like a huge length. The log shows it."""
    with socket.create_connection((HOST, port), timeout=10) as connection:
        connection.sendall(b"GET / HTTP/1.0\r\n\r\n")
        assert hung_up(connection)
    assert bench.events()[-1] == "message too long"


@covers("SEC-12", "SEC-20")
@kind("fault")
def test_client_that_vanishes_midway_does_no_harm(bench, port):
    """A connection cut partway through a message does not affect the next client."""
    with socket.create_connection((HOST, port), timeout=10) as connection:
        connection.sendall((500).to_bytes(4) + b"only a few bytes")
    connection, client = log_in(bench, port)
    with connection:
        assert client.command("status")["mode"] == "operational"


@covers("SEC-20")
@kind("abuse")
def test_silent_connections_are_dropped(bench, port):
    """Connections that fill every slot and say nothing are dropped after the time limit."""
    silent = [socket.create_connection((HOST, port), timeout=10) for _ in range(MAX_CONNECTIONS)]
    try:
        with socket.create_connection((HOST, port), timeout=10) as extra:
            assert hung_up(extra)
        assert all(hung_up(connection) for connection in silent)
    finally:
        for connection in silent:
            connection.close()
    connection, client = log_in(bench, port)
    connection.close()
