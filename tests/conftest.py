"""Test set-up, plus recording of evidence for the report."""

import json
import os
import platform
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).parents[1]))

from device.client import Client  # noqa: E402
from device.controller import Device, provision  # noqa: E402
from device.firmware import make_package  # noqa: E402

KINDS = ("function", "negative", "boundary", "fault", "abuse")
PASSWORD = "correct-horse-battery"
PASSPHRASE = "test passphrase"


class Factory:
    """Sets up one made-up device. Tests get copies, because set-up is slow."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.vendor = Ed25519PrivateKey.generate()
        self.keys = {n: Ed25519PrivateKey.generate() for n in ("vera", "olivia", "marcus")}
        roles = {"vera": "viewer", "olivia": "operator", "marcus": "maintainer"}
        users = [
            (name, PASSWORD, roles[name], key.public_key().public_bytes_raw())
            for name, key in self.keys.items()
        ]
        vendor_public = self.vendor.public_key().public_bytes_raw()
        package = make_package(self.vendor, b"made-up firmware", 5)
        self.identity = provision(folder, PASSPHRASE, vendor_public, package, users)


class Bench:
    """A fresh copy of the device for one test, with a clock the test controls."""

    def __init__(self, factory: Factory, folder: Path):
        shutil.copytree(factory.folder, folder)
        self.folder, self.time = folder, 1_000_000.0
        self.vendor, self.keys, self.identity = factory.vendor, factory.keys, factory.identity
        self.device = None
        self.restart()

    def package(self, version: int, key: Ed25519PrivateKey | None = None) -> dict:
        return make_package(key or self.vendor, b"made-up firmware", version)

    def restart(self, passphrase: str = PASSPHRASE) -> Device:
        self.device = Device(self.folder, passphrase, clock=lambda: self.time)
        return self.device

    def client(self) -> Client:
        return Client(self.device.connect().receive, self.identity)

    def login(self, name: str) -> Client:
        client = self.client()
        client.login(name, PASSWORD, self.keys[name])
        return client

    def events(self) -> list[str]:
        lines = (self.folder / "audit.log").read_text().splitlines()
        return [json.loads(line)["event"] for line in lines]


@pytest.fixture(scope="session")
def factory(tmp_path_factory):
    return Factory(tmp_path_factory.mktemp("factory"))


@pytest.fixture
def bench(factory, tmp_path):
    return Bench(factory, tmp_path / "device")


# Evidence

results = {}


def pytest_configure(config):
    config.addinivalue_line("markers", "covers(*requirements): requirements this test checks")
    config.addinivalue_line("markers", "kind(name): " + ", ".join(KINDS))
    if name := os.environ.get("REMOVE_CONTROL"):
        from validation.control_check import REMOVALS

        REMOVALS[name].remove()


def pytest_addoption(parser):
    parser.addoption("--evidence", help="save results to this JSON file")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    covers, kind = item.get_closest_marker("covers"), item.get_closest_marker("kind")
    if not covers or not kind or kind.args[0] not in KINDS:
        raise pytest.UsageError(f"{item.nodeid} needs a covers and a kind marker")
    if report.when == "call" or report.outcome != "passed":
        outcome = report.outcome
        if hasattr(report, "wasxfail"):
            outcome = "known issue"
        results[item.nodeid.replace("\\", "/")] = {
            "outcome": outcome,
            "kind": kind.args[0],
            "requirements": list(covers.args),
            "checks": (item.function.__doc__ or "").strip(),
        }


def pytest_sessionfinish(session):
    if path := session.config.getoption("--evidence"):
        evidence = {
            "run_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "python": platform.python_version(),
            "system": platform.system(),
            "tests": dict(sorted(results.items())),
        }
        Path(path).write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
