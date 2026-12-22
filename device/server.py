"""Serves the device over TCP, on this computer only.

Each message is a 4-byte length followed by that many bytes.
"""

import socket
import socketserver
import threading

from .controller import MAX_MESSAGE_BYTES, Device
from .errors import DeviceUnavailable

HOST = "127.0.0.1"
MAX_CONNECTIONS = 8
TIMEOUT_SECONDS = 30


def read_exactly(connection: socket.socket, count: int) -> bytes | None:
    data = b""
    while len(data) < count:
        part = connection.recv(count - len(data))
        if not part:
            return None
        data += part
    return data


def read_message(connection: socket.socket) -> bytes | None:
    header = read_exactly(connection, 4)
    if header is None or int.from_bytes(header) > MAX_MESSAGE_BYTES:
        return None
    return read_exactly(connection, int.from_bytes(header))


def write_message(connection: socket.socket, data: bytes) -> None:
    connection.sendall(len(data).to_bytes(4) + data)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        if not self.server.slots.acquire(blocking=False):
            return
        try:
            self.request.settimeout(self.server.timeout_seconds)
            conversation = self.server.device.connect()
            while (data := read_message(self.request)) is not None:
                reply = conversation.receive(data)
                if reply is None:
                    return
                write_message(self.request, reply)
        except (OSError, DeviceUnavailable):
            pass  # the client left, stalled, or the device is not in service
        finally:
            self.server.slots.release()


class DeviceServer(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, device: Device, port: int = 0, timeout_seconds: float = TIMEOUT_SECONDS):
        self.device, self.timeout_seconds = device, timeout_seconds
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__((HOST, port), _Handler)


def dial(port: int):
    """Connect to a device server. Returns the socket and an `exchange` function."""
    connection = socket.create_connection((HOST, port), timeout=10)

    def exchange(data: bytes) -> bytes | None:
        try:
            write_message(connection, data)
            return read_message(connection)
        except ConnectionError:
            return None

    return connection, exchange
