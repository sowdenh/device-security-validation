"""A security log that shows if anyone edits, reorders or shortens it.

Each entry's seal covers the entry before it, so the entries form a chain. The
device's sealed settings also hold how many entries there should be, which is
what gives away a log that was cut short.
"""

import hmac
from collections import deque
from pathlib import Path

from . import messages
from .errors import DeviceError
from .files import seal

START = "0" * 64
ALERT_COUNT = 5
ALERT_WINDOW_SECONDS = 60


class AuditLog:
    def __init__(self, path: Path, key: bytes):
        self._path, self._key = path, key
        self.count, self._last = 0, START

    def __repr__(self) -> str:
        return f"AuditLog({self.count} entries)"

    def load(self, expected_count: int) -> bool:
        """Read the log back. False means it was changed outside the device."""
        text = self._path.read_bytes() if self._path.exists() else b""
        *lines, unfinished = text.split(b"\n")
        for line in lines:
            if not self._accept(line):
                return False
        if self.count < expected_count:
            return False
        if unfinished:  # power was lost partway through writing one entry
            self._path.write_bytes(text[: len(text) - len(unfinished)])
        return True

    def _accept(self, line: bytes) -> bool:
        try:
            stored = messages.parse(line)
            mark = stored.pop("seal")
            good = hmac.compare_digest(mark, self._mark(stored))
        except (DeviceError, KeyError, TypeError):
            return False
        if good:
            self.count, self._last = self.count + 1, mark
        return good

    def _mark(self, entry: dict) -> str:
        return seal(self._key, b"log", self._last.encode() + messages.encode(entry))

    def set_aside(self) -> None:
        """Keep a damaged log for investigation and start a new one."""
        if self._path.exists():
            self._path.replace(self._path.with_suffix(".damaged"))
        self.count, self._last = 0, START

    def add(self, time: float, event: str, detail: str) -> None:
        entry = {"number": self.count, "time": time, "event": event, "detail": detail}
        mark = self._mark(entry)
        with self._path.open("ab") as file:
            file.write(messages.encode({**entry, "seal": mark}) + b"\n")
        self.count, self._last = self.count + 1, mark

    def recent(self, limit: int = 20) -> list[dict]:
        lines = self._path.read_bytes().splitlines()[-limit:]
        entries = [messages.parse(line) for line in lines]
        return [{k: v for k, v in entry.items() if k != "seal"} for entry in entries]


class IntrusionMonitor:
    """Raises an alert when refused requests come in a burst."""

    def __init__(self):
        self._times = deque()

    def refused(self, now: float) -> bool:
        self._times.append(now)
        while self._times and now - self._times[0] > ALERT_WINDOW_SECONDS:
            self._times.popleft()
        if len(self._times) < ALERT_COUNT:
            return False
        self._times.clear()
        return True
