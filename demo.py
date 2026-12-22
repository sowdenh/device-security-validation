"""Sets up a made-up device on this computer, then uses and misuses it."""

import argparse
import shutil
import threading
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from device.client import Client, ConnectionClosed
from device.controller import Device, provision
from device.errors import DeviceError
from device.firmware import make_package
from device.server import DeviceServer, dial

FOLDER = Path("demo_storage")
PASSPHRASE = "demo only, not a secret"
PASSWORD = "demo-password-1"


def attempt(label, action):
    try:
        print(f"  {label}: accepted {action()}")
    except DeviceError as error:
        print(f"  {label}: REFUSED ({error})")
    except ConnectionClosed:
        print(f"  {label}: REFUSED (the device hung up)")


def keep_moving(olivia, device):
    """Send a command every second, so there is traffic to look at."""
    print("Turning 5 degrees a second. Press Ctrl+C to stop.")
    shown = 0
    try:
        while True:
            olivia.command("set_azimuth", degrees=(device.azimuth + 5) % 360)
            for alert in device.alerts[shown:]:
                print(f"ALERT: {alert}")
            shown = len(device.alerts)
            time.sleep(1)
    except KeyboardInterrupt:
        print("Stopped.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--serve", action="store_true", help="keep running on port 5050 for the manual tests"
    )
    serve = parser.parse_args().serve
    shutil.rmtree(FOLDER, ignore_errors=True)
    vendor, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    keys = {name: Ed25519PrivateKey.generate() for name in ("olivia", "marcus")}
    roles = {"olivia": "operator", "marcus": "maintainer"}
    users = [(n, PASSWORD, roles[n], k.public_key().public_bytes_raw()) for n, k in keys.items()]
    first = make_package(vendor, b"made-up firmware, version 2", 2)
    identity = provision(
        FOLDER, PASSPHRASE, vendor.public_key().public_bytes_raw(), first, users
    )
    device = Device(FOLDER, PASSPHRASE)

    with DeviceServer(device, port=5050 if serve else 0) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        print(f"Device {device.mode} on 127.0.0.1:{port}\n")

        def client(name):
            made = Client(dial(port)[1], identity)
            made.login(name, PASSWORD, keys[name])
            return made

        if serve:
            keep_moving(client("olivia"), device)
            return

        print("Olivia, an operator")
        olivia = client("olivia")
        attempt("turn to 90 degrees", lambda: olivia.command("set_azimuth", degrees=90))
        attempt("turn to 360 degrees", lambda: olivia.command("set_azimuth", degrees=360))
        attempt("read the security log", lambda: olivia.command("read_log"))
        olivia.signing_key = attacker
        attempt("stop, signed with the wrong key", lambda: olivia.command("stop"))

        print("Marcus, a maintainer")
        marcus = client("marcus")
        for label, key, version in (
            ("firmware 3 signed by an attacker", attacker, 3),
            ("firmware 3 signed by the vendor", vendor, 3),
            ("older firmware 2 signed by the vendor", vendor, 2),
        ):
            package = make_package(key, b"made-up firmware", version)
            attempt(label, lambda: marcus.command("update_firmware", package=package))

        print("\nLast log entries")
        for entry in marcus.command("read_log")["entries"][-8:]:
            print(f"  {entry['number']:>3}  {entry['event']}  {entry['detail']}")

        device.open_case()
        print(f"\nCase opened: device is {device.mode}, keys erased: {device.keys.erased}")
        attempt("ask for status", lambda: marcus.command("status"))
        server.shutdown()


if __name__ == "__main__":
    main()
