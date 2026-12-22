"""Builds the traceability table and the test report from recorded results."""

import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).parents[1]
DOCS, EVIDENCE = ROOT / "docs", ROOT / "evidence"
KINDS = ("function", "negative", "boundary", "fault", "abuse")


def read_csv(name: str) -> list[dict]:
    with (DOCS / name).open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def read_json(name: str) -> dict:
    return json.loads((EVIDENCE / name).read_text(encoding="utf-8"))


def table(header: list[str], rows: list[list]) -> str:
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(str(cell) for cell in line) + " |" for line in lines)


def by_function(run: dict) -> dict[str, dict]:
    """Combine the cases of each test, such as test_x[1] and test_x[2]."""
    combined = {}
    for name, test in run["tests"].items():
        short = name.split("[")[0].removeprefix("tests/")
        entry = combined.setdefault(short, {**test, "outcomes": Counter()})
        entry["outcomes"][test["outcome"]] += 1
    return combined


def all_passed(test: dict) -> bool:
    return set(test["outcomes"]) == {"passed"}


def describe(outcomes: Counter) -> str:
    return ", ".join(f"{count} {outcome}" for outcome, count in sorted(outcomes.items()))


def problems(requirements, findings, first, current, controls) -> list[str]:
    """Anything that would make the report untrue."""
    known, found = {r["id"] for r in requirements}, []
    covered = {name for test in current.values() for name in test["requirements"]}
    found += [f"{name} has no test" for name in sorted(known - covered)]
    found += [f"{name} is tested but is not a requirement" for name in sorted(covered - known)]
    explained = {test for finding in findings for test in finding["tests"].split(";")}
    for name, test in current.items():
        if not all_passed(test) and name not in explained:
            found.append(f"{name} did not pass and has no finding")
    for finding in findings:
        for name in finding["tests"].split(";"):
            if name not in first or name not in current:
                found.append(f"{finding['id']} names a test with no result: {name}")
            elif all_passed(first[name]):
                found.append(f"{finding['id']}: {name} never failed on the first version")
            elif all_passed(current[name]) != (finding["status"] == "Closed"):
                found.append(f"{finding['id']} is {finding['status']} but {name} disagrees")
    found += [f"No test notices removing: {n}" for n, c in controls.items() if not c["noticed"]]
    return found


def build() -> list[str]:
    requirements, findings = read_csv("requirements.csv"), read_csv("findings.csv")
    first_run, current_run = read_json("baseline.json"), read_json("current.json")
    controls = read_json("control_check.json")
    first, current = by_function(first_run), by_function(current_run)
    if found := problems(requirements, findings, first, current, controls):
        return found

    open_findings = [f for f in findings if f["status"] != "Closed"]
    not_met = {f["requirement"]: f["id"] for f in open_findings}

    rows = []
    for requirement in requirements:
        name = requirement["id"]
        tests = {n: t for n, t in current.items() if name in t["requirements"]}
        for test in tests.values():
            assert all_passed(test) or name in not_met
        related = [f["id"] for f in findings if f["requirement"] == name]
        rows.append([
            name,
            requirement["requirement"],
            "<br>".join(f"`{n.split('::')[1]}` ({t['kind']}): {describe(t['outcomes'])}" for n, t in tests.items()),
            ", ".join(related) or "None",
            f"**Not met** ({not_met[name]})" if name in not_met else "Met",
        ])
    (DOCS / "traceability.md").write_text(
        "# Traceability\n\nEach requirement, the tests that check it, and the result. Built by "
        "`python -m validation.run` from the files in `evidence/`.\n\n"
        + table(["ID", "Requirement", "Tests and results", "Findings", "Status"], rows) + "\n",
        encoding="utf-8",
    )

    def totals(run):
        return Counter(test["outcome"] for test in run["tests"].values())

    before, after = totals(first_run), totals(current_run)
    kinds = Counter(test["kind"] for test in current_run["tests"].values())
    met = len(requirements) - len(not_met)
    finding_rows = [
        [f["id"], f["title"], f["severity"], f["origin"], f["requirement"], f["status"]] for f in findings
    ]
    details = "\n\n".join(
        f"### {f['id']}: {f['title']}\n\n{f['problem']}\n\n"
        f"{f['resolution']}\n\nEvidence:\n\n"
        + "\n".join(
            f"- `{name}`: first version {describe(first[name]['outcomes'])}. "
            f"Current version {describe(current[name]['outcomes'])}."
            for name in f["tests"].split(";")
        )
        for f in findings
    )
    outcomes = ("passed", "failed", "known issue")
    report = f"""# Security test report

The device meets {met} of {len(requirements)} requirements. {len(findings)} weaknesses were found:
{len(findings) - len(open_findings)} are fixed and retested, and {len(open_findings)} are open.

The first version was built with five weaknesses left in on purpose, to practise
finding and fixing them. The others were not planned. The table says which is which.

## Results

{table(["Run", "Date", "Python", "System", "Passed", "Failed", "Known issue"], [
    ["First version", first_run["run_at"], first_run["python"], first_run["system"], *(before[o] for o in outcomes)],
    ["Current version", current_run["run_at"], current_run["python"], current_run["system"], *(after[o] for o in outcomes)],
])}

A known issue is a test that shows an open finding is still there. The current
run has {", ".join(f"{kinds[k]} {k}" for k in KINDS)} test cases.

The manual procedures with Nmap and Wireshark are recorded separately in
[manual_procedures.md](manual_procedures.md) and are not counted here.

## Findings

{table(["ID", "Finding", "Severity", "Origin", "Requirement", "Status"], finding_rows)}

{details}

## Do the tests notice a missing control?

Each control was removed in turn, and the test that should notice was run. All
{len(controls)} removals were noticed.

{table(["Control removed", "Test that failed, as it should"], [[n, f"`{c['test']}`"] for n, c in controls.items()])}

## Limits

- The same project wrote the device and the tests. An independent tester would
  look in places this one did not.
- Passing tests show that these attacks fail. They do not prove there are no others.
- The device is made up and runs in Python, so nothing here covers real hardware.
"""
    (DOCS / "test_report.md").write_text(report, encoding="utf-8")
    print(f"{met} of {len(requirements)} requirements met, {len(open_findings)} findings open")
    return []


def main() -> bool:
    found = build()
    for problem in found:
        print("PROBLEM:", problem)
    return not found


if __name__ == "__main__":
    sys.exit(not main())
