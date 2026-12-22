"""Logging in, lockout, sessions and roles."""

import json

import pytest

from conftest import PASSWORD
from device.auth import Accounts
from device.errors import DeviceError
from device.policy import PERMISSIONS

covers, kind = pytest.mark.covers, pytest.mark.kind
EVERY_COMMAND = sorted(set().union(*PERMISSIONS.values()))


def fail_login(client, name="olivia", password="wrong-password", key=None):
    with pytest.raises(DeviceError) as error:
        client.login(name, password, key)
    return str(error.value)


@covers("SEC-01")
@kind("function")
def test_correct_login_is_accepted(bench):
    """The right name and password open a session with the right role."""
    assert bench.client().login("olivia", PASSWORD, None) == {"role": "operator"}


@covers("SEC-01")
@kind("negative")
@pytest.mark.parametrize("command", EVERY_COMMAND)
def test_nothing_works_before_login(bench, command):
    """Every command is refused until someone logs in."""
    client = bench.client()
    client.signing_key = bench.keys["marcus"]
    with pytest.raises(DeviceError, match="log in first"):
        client.command(command)


@covers("SEC-01")
@kind("abuse")
def test_failed_login_ends_the_earlier_session(bench):
    """A failed attempt to switch user does not leave the old user logged in."""
    client = bench.login("olivia")
    fail_login(client, "marcus", key=bench.keys["olivia"])
    with pytest.raises(DeviceError, match="log in first"):
        client.command("status")


@covers("SEC-02")
@kind("function")
def test_passwords_are_not_stored(bench):
    """Stored files hold salted hashes: no password, and no two hashes alike."""
    text = (bench.folder / "state.json").read_text()
    users = json.loads(text)["content"]["users"]
    assert PASSWORD not in text
    assert len({user["password_hash"] for user in users.values()}) == len(users)


@covers("SEC-02")
@kind("boundary")
def test_shortest_password():
    """11 characters is too short and 12 is accepted."""
    accounts = Accounts({})
    with pytest.raises(ValueError):
        accounts.add("new", "x" * 11, "viewer", bytes(32))
    accounts.add("new", "x" * 12, "viewer", bytes(32))


@covers("SEC-03")
@kind("boundary")
def test_lockout_starts_at_the_fifth_failure(bench):
    """After 4 failures the right password works. After 5 it does not."""
    client = bench.client()
    for _ in range(4):
        fail_login(client)
    client.login("olivia", PASSWORD, None)
    for _ in range(5):
        fail_login(client)
    fail_login(client, password=PASSWORD)


@covers("SEC-03")
@kind("abuse")
def test_reconnecting_does_not_avoid_lockout(bench):
    """An attacker who opens a new connection for every guess is still locked out."""
    for _ in range(5):
        fail_login(bench.client())
    fail_login(bench.client(), password=PASSWORD)


@covers("SEC-03")
@kind("abuse")
def test_restarting_does_not_avoid_lockout(bench):
    """Switching the device off and on does not clear the failure count."""
    for _ in range(5):
        fail_login(bench.client())
    bench.restart()
    fail_login(bench.client(), password=PASSWORD)


@covers("SEC-03")
@kind("boundary")
def test_lockout_lasts_five_minutes(bench):
    """The account is still locked at 299 seconds and open at 300."""
    for _ in range(5):
        fail_login(bench.client())
    bench.time += 299
    fail_login(bench.client(), password=PASSWORD)
    bench.time += 1
    bench.login("olivia")


@covers("SEC-04")
@kind("abuse")
def test_login_errors_do_not_reveal_accounts(bench):
    """Wrong name, wrong password, disabled and locked accounts all look the same."""
    bench.login("marcus").command("disable_user", user="vera")
    replies = {
        fail_login(bench.client(), "nobody"),
        fail_login(bench.client(), "vera", PASSWORD),
    }
    for _ in range(6):
        replies.add(fail_login(bench.client(), "olivia"))
    assert replies == {"login failed"}


@covers("SEC-05")
@kind("boundary")
def test_idle_session_expires(bench):
    """A session survives 300 idle seconds and ends at 301."""
    client = bench.login("olivia")
    bench.time += 300
    client.command("status")
    bench.time += 301
    with pytest.raises(DeviceError, match="log in first"):
        client.command("status")


@covers("SEC-06")
@kind("negative")
@pytest.mark.parametrize("name, role", [("vera", "viewer"), ("olivia", "operator"), ("marcus", "maintainer")])
def test_every_role_against_every_command(bench, name, role):
    """Each role is refused every command that is not on its list."""
    client = bench.login(name)
    for command in EVERY_COMMAND:
        try:
            client.command(command)
            permitted = True
        except DeviceError as error:
            permitted = str(error) != "not permitted"
        assert permitted == (command in PERMISSIONS[role]), command


@covers("SEC-06")
@kind("abuse")
@pytest.mark.parametrize("command", ["open_case", "_do_status", "__init__", "reboot", ""])
def test_unknown_commands_are_refused(bench, command):
    """Internal names and made-up commands cannot be reached from outside."""
    with pytest.raises(DeviceError, match="not permitted"):
        bench.login("marcus").command(command)


@covers("SEC-07")
@kind("abuse")
def test_disabling_a_user_ends_their_access_at_once(bench):
    """A user who is already logged in loses access when the account is disabled."""
    olivia = bench.login("olivia")
    olivia.command("set_azimuth", degrees=10)
    bench.login("marcus").command("disable_user", user="olivia")
    with pytest.raises(DeviceError):
        olivia.command("set_azimuth", degrees=200)
    assert bench.device.azimuth == 10
