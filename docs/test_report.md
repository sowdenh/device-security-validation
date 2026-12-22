# Security test report

The device meets 21 of 23 requirements. 9 weaknesses were found:
7 are fixed and retested, and 2 are open.

The first version was built with five weaknesses left in on purpose, to practise
finding and fixing them. The others were not planned. The table says which is which.

## Results

| Run | Date | Python | System | Passed | Failed | Known issue |
| --- | --- | --- | --- | --- | --- | --- |
| First version | 2026-12-22 21:11 UTC | 3.13.18 | Linux | 115 | 14 | 2 |
| Current version | 2026-12-22 21:13 UTC | 3.13.18 | Linux | 129 | 0 | 2 |

A known issue is a test that shows an open finding is still there. The current
run has 6 function, 47 negative, 32 boundary, 15 fault, 31 abuse test cases.

The manual procedures with Nmap and Wireshark are recorded separately in
[manual_procedures.md](manual_procedures.md) and are not counted here.

## Findings

| ID | Finding | Severity | Origin | Requirement | Status |
| --- | --- | --- | --- | --- | --- |
| F-01 | Older firmware is accepted | High | Left in on purpose | SEC-14 | Closed |
| F-02 | Reconnecting avoids the login lockout | High | Left in on purpose | SEC-03 | Closed |
| F-03 | Disabled users keep access until they disconnect | Medium | Left in on purpose | SEC-07 | Closed |
| F-04 | Not-a-number and true/false pass as an angle | Medium | Left in on purpose | SEC-11 | Closed |
| F-05 | Deeply nested messages cause an unhandled error | Medium | Left in on purpose | SEC-12 | Closed |
| F-06 | Half a character in a password causes an unhandled error | Low | Unplanned | SEC-12 | Closed |
| F-07 | Oversized network messages are not logged | Low | Unplanned | SEC-18 | Closed |
| F-08 | The security log can grow without limit | Medium | Unplanned | SEC-22 | Open |
| F-09 | An old copy of storage can be put back | Medium | Unplanned | SEC-23 | Open |

### F-01: Older firmware is accepted

Any firmware the vendor ever signed could be installed, including versions with known holes.

The device now compares the version with the newest one installed.

Evidence:

- `test_firmware.py::test_older_firmware_is_refused`: first version 1 failed. Current version 1 passed.
- `test_firmware.py::test_older_firmware_copied_into_storage_is_refused`: first version 1 failed. Current version 1 passed.

### F-02: Reconnecting avoids the login lockout

Failures were counted for each connection, so an attacker could reconnect and keep guessing.

Failures are now counted for each account in sealed storage.

Evidence:

- `test_accounts.py::test_reconnecting_does_not_avoid_lockout`: first version 1 failed. Current version 1 passed.
- `test_accounts.py::test_restarting_does_not_avoid_lockout`: first version 1 failed. Current version 1 passed.
- `test_accounts.py::test_lockout_lasts_five_minutes`: first version 1 failed. Current version 1 passed.

### F-03: Disabled users keep access until they disconnect

The role was read once at login and remembered.

The role is now looked up for every command.

Evidence:

- `test_accounts.py::test_disabling_a_user_ends_their_access_at_once`: first version 1 failed. Current version 1 passed.

### F-04: Not-a-number and true/false pass as an angle

NaN is neither below 0 nor above 360, so it passed the range check. Python also counts True as 1.

Values must now be true numbers before the range check runs.

Evidence:

- `test_commands.py::test_azimuth_not_a_real_number`: first version 2 failed, 5 passed. Current version 7 passed.

### F-05: Deeply nested messages cause an unhandled error

Thousands of nested brackets broke the JSON reader. No login was needed, and nothing was logged.

The error is now caught both when reading and when writing messages.

Evidence:

- `test_commands.py::test_malformed_request_is_refused_cleanly`: first version 2 failed, 8 passed. Current version 10 passed.
- `test_commands.py::test_malformed_handshake_is_refused_cleanly`: first version 1 failed, 4 passed. Current version 5 passed.
- `test_commands.py::test_nested_arguments_never_crash_the_device`: first version 2 failed, 6 passed. Current version 8 passed.

### F-06: Half a character in a password causes an unhandled error

JSON can hold half of a two-part character, which Python cannot encode. No login was needed.

Such passwords are now hashed and refused like any wrong password.

Evidence:

- `test_commands.py::test_malformed_request_is_refused_cleanly`: first version 2 failed, 8 passed. Current version 10 passed.

### F-07: Oversized network messages are not logged

The server hung up on oversized messages without telling the device, so a port scan could leave no trace. Found while planning the Nmap procedure.

The server now reports them to the security log and the alert counter.

Evidence:

- `test_server.py::test_oversized_messages_are_logged`: first version 1 failed. Current version 1 passed.

### F-08: The security log can grow without limit

Junk connections each add a log entry. A flood of them could fill the storage. Found during threat modelling.

Proposed: keep a fixed number of entries, and combine repeated ones.

Evidence:

- `test_storage.py::test_log_does_not_grow_forever`: first version 1 known issue. Current version 1 known issue.

### F-09: An old copy of storage can be put back

Someone with access to the storage can restore a complete old copy, which brings back disabled accounts and old firmware. Found during threat modelling.

Needs a counter in secure hardware that can only go up. Software alone cannot fix this.

Evidence:

- `test_storage.py::test_restoring_an_old_copy_is_noticed`: first version 1 known issue. Current version 1 known issue.

## Do the tests notice a missing control?

Each control was removed in turn, and the test that should notice was run. All
16 removals were noticed.

| Control removed | Test that failed, as it should |
| --- | --- |
| Password check | `test_accounts.py::test_login_errors_do_not_reveal_accounts` |
| Account lockout | `test_accounts.py::test_reconnecting_does_not_avoid_lockout` |
| Idle time limit | `test_accounts.py::test_idle_session_expires` |
| Role permissions | `test_accounts.py::test_every_role_against_every_command` |
| Disabled accounts | `test_accounts.py::test_disabling_a_user_ends_their_access_at_once` |
| Command signatures | `test_channel.py::test_wrong_signing_key_is_refused` |
| Record integrity check | `test_channel.py::test_any_flipped_bit_is_noticed` |
| Command value limits | `test_commands.py::test_azimuth_out_of_range` |
| Firmware signature | `test_firmware.py::test_altered_update_is_refused` |
| Firmware rollback check | `test_firmware.py::test_older_firmware_is_refused` |
| Safe file replacement | `test_firmware.py::test_interrupted_update_keeps_old_firmware` |
| Key erasure on tamper | `test_storage.py::test_opening_the_case_erases_keys` |
| Seal on stored settings | `test_storage.py::test_edited_settings_lock_the_device` |
| Security log check | `test_storage.py::test_changed_log_is_noticed` |
| Intrusion alerts | `test_storage.py::test_burst_of_refusals_raises_an_alert` |
| Message size limit | `test_server.py::test_oversized_message_is_refused_before_reading_it` |

## Limits

- The same project wrote the device and the tests. An independent tester would
  look in places this one did not.
- Passing tests show that these attacks fail. They do not prove there are no others.
- The device is made up and runs in Python, so nothing here covers real hardware.
