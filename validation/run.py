"""Runs the tests, checks the tests, and builds the report."""

import subprocess
import sys

from . import control_check, report


def main() -> bool:
    print("Running the tests")
    tests = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--evidence=evidence/current.json"],
        cwd=report.ROOT,
    )
    if tests.returncode:
        return False
    print("\nRemoving one control at a time")
    noticed = control_check.main()
    print("\nBuilding the report")
    return report.main() and noticed


if __name__ == "__main__":
    sys.exit(not main())
