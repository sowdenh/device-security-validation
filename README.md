# Device security validation

A made-up device with security controls, and the work of proving whether they
hold: requirements, a threat model, a test plan, tests, findings and a report.
Written in Python.

The device turns an imaginary antenna. It is not based on any real product, and
every test targets only this device on your own computer.

**Result:** 21 of 23 requirements met. Nine weaknesses found, seven fixed and
retested, two open. See the [test report](docs/test_report.md).

Five of the nine were left in the first version on purpose, to practise finding
and fixing them. The report marks which.

## Read it in this order

1. [Requirements](docs/requirements.csv): what the device must do
2. [Threat model](docs/threat_model.md): who might attack it, and how
3. [Test plan](docs/test_plan.md): how each requirement is checked
4. [Traceability](docs/traceability.md): requirement to test to result
5. [Test report](docs/test_report.md): findings, fixes and limits
6. [Manual procedures](docs/manual_procedures.md): checks with Nmap and Wireshark

## Run it on Windows

Needs Python 3.11 or newer. In PowerShell:

```
py -3.15 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python demo.py
.venv\Scripts\python -m validation.run
```

`demo.py` logs in as two users and shows what the device accepts and refuses.
`validation.run` runs every test, removes each control in turn to check that a
test notices, and rebuilds the traceability table and report. It takes about
half a minute.

On Linux or macOS, use `python3` and `.venv/bin/python` instead.

## See the first version fail

Commit `495083a` is the first version, with the weaknesses still in it.

```
git checkout 495083a -- device
.venv\Scripts\python -m pytest
git checkout main -- device
```

## Where things are

| Folder | Holds |
| --- | --- |
| `device/` | The made-up device: login, roles, encryption, firmware checks, log |
| `tests/` | The tests, each marked with its kind and the requirements it covers |
| `validation/` | The control check and the report builder |
| `evidence/` | Recorded results for the first and current versions |
| `docs/` | The documents listed above |
