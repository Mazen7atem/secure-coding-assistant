"""Runs the detectors and builds the result. Owner: Member 1."""

import logging
from datetime import UTC, datetime
from uuid import uuid4

from app.contracts.detector import Detector
from app.contracts.models import (
    Confidence,
    Finding,
    InputFile,
    Language,
    RawFinding,
    Rule,
    ScanError,
    ScanResult,
    Severity,
)
from app.engine.parser import first_syntax_error, parse
from app.engine.registry import get_detectors, load_rules

logger = logging.getLogger(__name__)

# The enums list their values from most to least important.
SEVERITY_ORDER = {severity: position for position, severity in enumerate(Severity)}
CONFIDENCE_ORDER = {confidence: position for position, confidence in enumerate(Confidence)}


def scan(files: list[InputFile]) -> ScanResult:
    """Scan the files and return complete findings.

    Runs the detectors for each language, merges the rule text into each RawFinding,
    removes duplicates, and sorts by severity. A file or detector that fails is
    reported in `errors` and does not stop the scan.
    """
    rules = load_rules()
    detectors = {language: get_detectors(language) for language in {f.language for f in files}}
    found: list[tuple[RawFinding, Language]] = []
    errors: list[ScanError] = []
    unfinished: set[str] = set()
    files_scanned = 0

    for file in files:
        try:
            source_file = parse(file)
            error_line = first_syntax_error(source_file)
        except Exception:
            logger.exception("Could not parse %s", file.path)
            errors.append(ScanError(file=file.path, message="This file could not be parsed."))
            continue

        files_scanned += 1
        if error_line is not None:
            errors.append(
                ScanError(
                    file=file.path,
                    message=f"Syntax error near line {error_line}. "
                    "The rest of the file was scanned, but problems may be missing.",
                )
            )

        for detector in detectors[file.language]:
            try:
                raw_findings = list(detector.detect(source_file))
                _check_rule_ids(detector, raw_findings, rules)
            except NotImplementedError:
                unfinished.add(detector.rule_id)
            except Exception as error:
                # One broken detector must not hide what the others find. RecursionError
                # is also caught here.
                logger.exception("Detector %s failed on %s", detector.rule_id, file.path)
                errors.append(
                    ScanError(
                        file=file.path,
                        message=f"The detector '{detector.rule_id}' failed "
                        f"({type(error).__name__}), so this file was not checked for it.",
                    )
                )
            else:
                found.extend((raw, file.language) for raw in raw_findings)

    errors.extend(
        ScanError(message=f"The detector '{rule_id}' is not finished yet, so it was not used.")
        for rule_id in sorted(unfinished)
    )
    findings = _complete(found, rules)
    return ScanResult(
        id=str(uuid4()),
        created_at=datetime.now(UTC),
        files_scanned=files_scanned,
        findings=findings,
        counts_by_severity={
            severity: sum(finding.severity is severity for finding in findings)
            for severity in Severity
        },
        errors=errors,
    )


def _check_rule_ids(
    detector: Detector, raw_findings: list[RawFinding], rules: dict[str, Rule]
) -> None:
    for raw in raw_findings:
        if raw.rule_id not in rules:
            raise LookupError(f"{type(detector).__name__} used the unknown rule '{raw.rule_id}'")


def _complete(found: list[tuple[RawFinding, Language]], rules: dict[str, Rule]) -> list[Finding]:
    """Remove duplicates, sort, and add the rule text and an id to each finding."""
    ordered = sorted(_remove_duplicates(found), key=lambda item: _sort_key(item[0], rules))
    return [
        _merge(raw, language, rules[raw.rule_id], finding_id=f"finding-{number}")
        for number, (raw, language) in enumerate(ordered, start=1)
    ]


def _remove_duplicates(
    found: list[tuple[RawFinding, Language]],
) -> list[tuple[RawFinding, Language]]:
    """Keep one finding for each rule and place: the most certain one."""
    best: dict[tuple, tuple[RawFinding, Language]] = {}
    for raw, language in found:
        # end_line and snippet keep two different calls apart that start at the same place,
        # and two files that have the same path.
        key = (raw.rule_id, raw.file, raw.line, raw.column, raw.end_line, raw.snippet)
        if key not in best or _certainty(raw) < _certainty(best[key][0]):
            best[key] = (raw, language)
    return list(best.values())


def _certainty(raw: RawFinding) -> tuple[int, int]:
    """Smaller is better: high confidence first, then the longest trace."""
    return CONFIDENCE_ORDER[raw.confidence], -len(raw.trace)


def _sort_key(raw: RawFinding, rules: dict[str, Rule]) -> tuple:
    severity = SEVERITY_ORDER[rules[raw.rule_id].severity]
    return severity, raw.file, raw.line, raw.column, raw.rule_id, raw.end_line, raw.snippet


def _merge(raw: RawFinding, language: Language, rule: Rule, *, finding_id: str) -> Finding:
    # Every rule has at least one example. Use it if there is none for this language.
    example = rule.examples.get(language) or next(iter(rule.examples.values()))
    return Finding(
        **raw.model_dump(),
        **rule.model_dump(exclude={"id", "examples"}),
        id=finding_id,
        vulnerable_example=example.vulnerable,
        fixed_example=example.fixed,
    )
