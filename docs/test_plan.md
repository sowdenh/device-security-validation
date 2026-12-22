# Security test plan

## Goal

Show, with evidence, whether the made-up device meets the 23 requirements in
[requirements.csv](requirements.csv), and track every weakness until it is
fixed or openly left open.

## Scope

In scope: the code in `device/`, its stored files and its one local port.

Out of scope: the `cryptography` library, Python, the operating system, and any
real device. Every test targets only the made-up device on the same computer.

## Kinds of test

| Kind | Question it asks | Example |
| --- | --- | --- |
| Function | Does the control work in normal use? | A genuine update installs |
| Negative | Is wrong input refused? | A command with no signature |
| Boundary | Is the limit exactly where it should be? | 359.999 passes, 360 does not |
| Fault | What happens when something breaks? | Power lost during an update |
| Abuse | Can someone misuse it on purpose? | Reconnecting to avoid a lockout |

## Method

1. Run every test against the first version, and record what fails.
2. Write a finding for each weakness, with a severity and the requirement it breaks.
3. Fix it, then run every test again.
4. Remove each control in turn and check that a test notices.
5. Build the traceability table and the report from the recorded results.

Steps 3 to 5 are one command: `python -m validation.run`.

Each automated test starts with a fresh copy of the device in a temporary
folder and a clock that the test controls. Tests that need real tools are in
[manual_procedures.md](manual_procedures.md).

## Severity

| Level | Meaning |
| --- | --- |
| High | Defeats a main control, such as login or firmware checks |
| Medium | Weakens a control, or needs access the attacker may not have |
| Low | Little effect alone, but helps an attacker or hides one |

## A requirement is met when

- at least one test covers it,
- every test that covers it passes, and
- no finding against it is open.

## A finding is closed when

- its tests failed on the first version, and
- the same tests pass on the current version.

The report builder checks both rules and stops if a finding breaks them.
