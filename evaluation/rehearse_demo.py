"""Rehearses the demo: `python evaluation/rehearse_demo.py`. Owner: Everyone (ALL-4).

For each vulnerable sample it does what we do on stage, through the real API: scan the vulnerable
file, scan the fixed file, compare both scans and download the report. It needs no internet and no
running server. The samples are only read as text, never run.
"""

import argparse
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from evaluate import (
    DEFAULT_EXPECTED_PATH,
    DEFAULT_SAMPLES_DIR,
    LANGUAGE_BY_EXTENSION,
    load_expected,
    load_rule_ids,
)
from fastapi.testclient import TestClient

from app.main import app


@dataclass
class DemoStep:
    """The result for one pair of samples. The step is ready when `problems` is empty."""

    rule_id: str
    sample: str
    problems: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)


def _scan(client: TestClient, path: Path) -> dict:
    response = client.post(
        "/api/scan/file",
        files={"file": (path.name, path.read_bytes())},
        data={"language": LANGUAGE_BY_EXTENSION[path.suffix].value},
    )
    response.raise_for_status()
    return response.json()


def _places(findings: Iterable[dict]) -> list[tuple[str, int]]:
    return sorted((finding["rule_id"], finding["line"]) for finding in findings)


def rehearse_sample(
    client: TestClient, samples_dir: Path, sample: str, expected: list[tuple[str, int]]
) -> DemoStep:
    """Scan, fix, scan again, compare and download the report for one vulnerable sample."""
    step = DemoStep(rule_id=expected[0][0], sample=sample.removeprefix("vulnerable/"))
    fixed_path = samples_dir / "fixed" / step.sample
    if not fixed_path.is_file():
        step.problems.append("the fixed sample is missing")
        return step

    before = _scan(client, samples_dir / sample)
    after = _scan(client, fixed_path)
    step.findings = before["findings"]
    if _places(before["findings"]) != sorted(expected):
        step.problems.append(f"expected {expected}, found {_places(before['findings'])}")
    if after["findings"]:
        step.problems.append(f"the fixed sample still has {_places(after['findings'])}")

    changes = client.get(f"/api/scans/{before['id']}/compare/{after['id']}").json()
    if _places(changes["fixed"]) != sorted(expected) or changes["remaining"] or changes["new"]:
        step.problems.append("the comparison does not show the finding as fixed")

    report = client.get(f"/api/scans/{before['id']}/report")
    if not report.is_success or not all(f["name"] in report.text for f in before["findings"]):
        step.problems.append("the report is not complete")
    return step


def rehearse(
    samples_dir: Path = DEFAULT_SAMPLES_DIR,
    expected_path: Path = DEFAULT_EXPECTED_PATH,
    rule_ids: list[str] | None = None,
) -> list[DemoStep]:
    """Rehearse every vulnerable sample. A type without a sample is a step with a problem."""
    client = TestClient(app)
    steps = [
        rehearse_sample(client, samples_dir, sample, findings)
        for sample, findings in load_expected(expected_path).items()
        if findings
    ]
    covered = {step.rule_id for step in steps}
    for rule_id in rule_ids or load_rule_ids():
        if rule_id not in covered:
            steps.append(DemoStep(rule_id, "-", ["there is no sample yet"]))
    return steps


def _print_findings(step: DemoStep) -> None:
    for finding in step.findings:
        print(f"      {finding['severity'].upper()}: {finding['name']}, line {finding['line']}")
        for trace_step in finding["trace"]:
            print(f"        line {trace_step['line']}: {trace_step['description']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rehearse the demo with all samples.")
    parser.add_argument("--show", action="store_true", help="Also print each finding and its path.")
    args = parser.parse_args(argv)

    start = time.perf_counter()
    steps = rehearse()
    seconds = time.perf_counter() - start

    for step in steps:
        print(f"{'NOT READY' if step.problems else 'READY':<9}  {step.rule_id:<26} {step.sample}")
        for problem in step.problems:
            print(f"      {problem}")
        if args.show:
            _print_findings(step)

    types = {step.rule_id for step in steps}
    ready = types - {step.rule_id for step in steps if step.problems}
    print(f"\n{len(ready)} of {len(types)} vulnerability types are ready ({seconds:.1f} s).")
    return 0 if ready == types else 1


if __name__ == "__main__":
    raise SystemExit(main())
