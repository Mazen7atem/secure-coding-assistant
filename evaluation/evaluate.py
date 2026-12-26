"""Measures the detectors on our samples: `python evaluation/evaluate.py`. Owner: Member 2."""

import argparse
import importlib
import inspect
import pkgutil
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

import tree_sitter_c
import tree_sitter_javascript
import tree_sitter_python
import yaml
from tree_sitter import Language as Grammar
from tree_sitter import Parser

from app import detectors
from app.contracts.detector import Detector, SourceFile
from app.contracts.models import LANGUAGES, InputFile, Language
from app.engine import scanner
from app.paths import REPO_ROOT, RULES_DIR

DEFAULT_SAMPLES_DIR = REPO_ROOT / "samples"
DEFAULT_EXPECTED_PATH = REPO_ROOT / "evaluation" / "expected.yaml"

LANGUAGE_BY_EXTENSION: dict[str, Language] = {
    ext: info.id for info in LANGUAGES for ext in info.extensions
}

FindingKey = tuple[str, str, int]  # (relative_file, rule_id, line)
ScanFunc = Callable[[list[InputFile]], list[FindingKey]]


@dataclass(frozen=True)
class RuleMetrics:
    """Evaluation counts and derived scores for one vulnerability type."""

    rule_id: str
    tp: int
    fp: int
    fn: int

    @property
    def precision(self) -> float | None:
        denom = self.tp + self.fp
        return self.tp / denom if denom > 0 else None

    @property
    def recall(self) -> float | None:
        denom = self.tp + self.fn
        return self.tp / denom if denom > 0 else None


@dataclass(frozen=True)
class EvaluationReport:
    """Full evaluation output across all rules and sample files."""

    metrics: list[RuleMetrics]
    total: RuleMetrics
    files_evaluated: int
    unlisted_samples: list[str]
    false_positives: list[FindingKey]
    false_negatives: list[FindingKey]
    used_fallback_scanner: bool


def load_rule_ids(rules_dir: Path = RULES_DIR) -> list[str]:
    """Return every rule id defined in backend/app/rules/*.yaml, sorted."""
    return sorted(path.stem for path in rules_dir.glob("*.yaml"))


def load_expected(expected_path: Path = DEFAULT_EXPECTED_PATH) -> dict[str, list[tuple[str, int]]]:
    """Read evaluation/expected.yaml into a mapping of relative path -> [(rule_id, line)]."""
    raw = yaml.safe_load(expected_path.read_text(encoding="utf-8")) or {}
    entries = raw.get("samples") or []
    expected: dict[str, list[tuple[str, int]]] = {}
    for entry in entries:
        rel_file = str(entry["file"])
        findings = [(str(item["rule_id"]), int(item["line"])) for item in entry.get("findings", [])]
        expected[rel_file] = findings
    return expected


def discover_sample_files(samples_dir: Path = DEFAULT_SAMPLES_DIR) -> list[str]:
    """Return all supported sample source files under samples/, relative to samples_dir."""
    found: list[str] = []
    for folder in ("vulnerable", "fixed"):
        base = samples_dir / folder
        if not base.exists():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix.lower() in LANGUAGE_BY_EXTENSION:
                found.append(path.relative_to(samples_dir).as_posix())
    return found


def load_input_files(sample_paths: Iterable[str], samples_dir: Path) -> list[InputFile]:
    """Read sample source files as text (never executed or imported)."""
    inputs: list[InputFile] = []
    for rel_path in sample_paths:
        full_path = samples_dir / rel_path
        if not full_path.is_file():
            raise FileNotFoundError(f"Expected sample file not found: {rel_path}")
        language = LANGUAGE_BY_EXTENSION.get(full_path.suffix.lower())
        if language is None:
            raise ValueError(f"Unsupported sample file extension: {rel_path}")
        text = full_path.read_text(encoding="utf-8")
        inputs.append(InputFile(path=rel_path, language=language, text=text))
    return inputs


def _scan_with_available_detectors(files: list[InputFile]) -> list[FindingKey]:
    """Fallback runner used only until M1-3 (app.engine.scanner.scan) is implemented."""
    grammars = {
        Language.PYTHON: Grammar(tree_sitter_python.language()),
        Language.JAVASCRIPT: Grammar(tree_sitter_javascript.language()),
        Language.C: Grammar(tree_sitter_c.language()),
    }
    detector_instances: list[Detector] = []
    for info in pkgutil.walk_packages(detectors.__path__, f"{detectors.__name__}."):
        module = importlib.import_module(info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if issubclass(cls, Detector) and cls.__module__ == module.__name__:
                detector_instances.append(cls())

    found: list[FindingKey] = []
    for item in files:
        tree = Parser(grammars[item.language]).parse(item.text.encode("utf-8"))
        source = SourceFile(path=item.path, language=item.language, text=item.text, tree=tree)
        for detector in detector_instances:
            if item.language not in detector.languages:
                continue
            try:
                raw_findings = detector.detect(source)
            except NotImplementedError:
                continue
            for finding in raw_findings:
                found.append((finding.file, finding.rule_id, finding.line))
    return found


def scan_samples(files: list[InputFile]) -> tuple[list[FindingKey], bool]:
    """Run app.engine.scanner.scan on the files, falling back if M1-3 is still a stub."""
    if not files:
        return [], False
    try:
        result = scanner.scan(files)
    except NotImplementedError:
        return _scan_with_available_detectors(files), True
    return [(f.file, f.rule_id, f.line) for f in result.findings], False


def score_findings(
    expected_keys: Iterable[FindingKey],
    actual_keys: Iterable[FindingKey],
    rule_ids: Iterable[str],
) -> tuple[list[RuleMetrics], RuleMetrics, list[FindingKey], list[FindingKey]]:
    """Compute per-rule TP/FP/FN/precision/recall and overall micro-averaged totals."""
    expected_counts = Counter(expected_keys)
    actual_counts = Counter(actual_keys)

    all_rules = list(rule_ids)
    extra_rules = sorted(
        {rule_id for _, rule_id, _ in (*expected_counts, *actual_counts)} - set(all_rules)
    )
    all_rules.extend(extra_rules)

    tp_by_rule: Counter[str] = Counter()
    fp_by_rule: Counter[str] = Counter()
    fn_by_rule: Counter[str] = Counter()
    false_positives: list[FindingKey] = []
    false_negatives: list[FindingKey] = []

    for key in sorted(set(expected_counts) | set(actual_counts)):
        _, rule_id, _ = key
        exp_n = expected_counts[key]
        act_n = actual_counts[key]
        tp_n = min(exp_n, act_n)
        fp_n = max(0, act_n - exp_n)
        fn_n = max(0, exp_n - act_n)

        tp_by_rule[rule_id] += tp_n
        fp_by_rule[rule_id] += fp_n
        fn_by_rule[rule_id] += fn_n
        false_positives.extend([key] * fp_n)
        false_negatives.extend([key] * fn_n)

    metrics = [
        RuleMetrics(
            rule_id=rule_id,
            tp=tp_by_rule[rule_id],
            fp=fp_by_rule[rule_id],
            fn=fn_by_rule[rule_id],
        )
        for rule_id in all_rules
    ]
    total = RuleMetrics(
        rule_id="TOTAL",
        tp=sum(m.tp for m in metrics),
        fp=sum(m.fp for m in metrics),
        fn=sum(m.fn for m in metrics),
    )
    return metrics, total, false_positives, false_negatives


def evaluate(
    *,
    samples_dir: Path = DEFAULT_SAMPLES_DIR,
    expected_path: Path = DEFAULT_EXPECTED_PATH,
    rules_dir: Path = RULES_DIR,
    scan_fn: ScanFunc | None = None,
) -> EvaluationReport:
    """Scan all expected samples and score actual findings against expected.yaml."""
    rule_ids = load_rule_ids(rules_dir)
    expected_map = load_expected(expected_path)
    discovered = discover_sample_files(samples_dir)
    unlisted = [path for path in discovered if path not in expected_map]

    sample_paths = list(expected_map)
    input_files = load_input_files(sample_paths, samples_dir)

    if scan_fn is not None:
        actual_keys = scan_fn(input_files)
        used_fallback = False
    else:
        actual_keys, used_fallback = scan_samples(input_files)

    expected_keys = [
        (rel_file, rule_id, line)
        for rel_file, items in expected_map.items()
        for rule_id, line in items
    ]
    metrics, total, fps, fns = score_findings(expected_keys, actual_keys, rule_ids)
    return EvaluationReport(
        metrics=metrics,
        total=total,
        files_evaluated=len(input_files),
        unlisted_samples=unlisted,
        false_positives=fps,
        false_negatives=fns,
        used_fallback_scanner=used_fallback,
    )


def _format_pct(value: float | None) -> str:
    return f"{value * 100:5.1f}%" if value is not None else "   N/A"


def format_table(report: EvaluationReport) -> str:
    """Format the per-rule evaluation metrics as an aligned table."""
    name_width = max(len("Vulnerability Type"), *(len(m.rule_id) for m in report.metrics))
    header = (
        f"{'Vulnerability Type':<{name_width}} | "
        f"{'TP':>3} | {'FP':>3} | {'FN':>3} | {'Precision':>9} | {'Recall':>6}"
    )
    sep = f"{'-' * name_width}-+-----+-----+-----+-----------+-------"

    def row(m: RuleMetrics) -> str:
        return (
            f"{m.rule_id:<{name_width}} | "
            f"{m.tp:>3} | {m.fp:>3} | {m.fn:>3} | "
            f"{_format_pct(m.precision):>9} | {_format_pct(m.recall):>6}"
        )

    lines = [header, sep, *(row(m) for m in report.metrics), sep, row(report.total)]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate detectors on samples/ against evaluation/expected.yaml."
    )
    parser.add_argument("--samples", type=Path, default=DEFAULT_SAMPLES_DIR)
    parser.add_argument("--expected", type=Path, default=DEFAULT_EXPECTED_PATH)
    parser.add_argument(
        "--details",
        action="store_true",
        help="Also list individual false positives and false negatives.",
    )
    args = parser.parse_args(argv)

    report = evaluate(samples_dir=args.samples, expected_path=args.expected)
    print(format_table(report))
    print(
        f"\nEvaluated {report.files_evaluated} sample file(s) across {len(report.metrics)} types."
    )

    if report.used_fallback_scanner:
        print(
            "Note: scanner.scan (M1-3) is not implemented yet; ran implemented detectors directly."
        )
    if report.unlisted_samples:
        print("Warning: sample files not listed in expected.yaml:")
        for rel_path in report.unlisted_samples:
            print(f"  - {rel_path}")
    if args.details:
        if report.false_positives:
            print("\nFalse positives:")
            for rel_file, rule_id, line in report.false_positives:
                print(f"  - {rel_file}:{line} ({rule_id})")
        if report.false_negatives:
            print("\nFalse negatives:")
            for rel_file, rule_id, line in report.false_negatives:
                print(f"  - {rel_file}:{line} ({rule_id})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
