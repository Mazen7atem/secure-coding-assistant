"""Tests for the evaluation harness in evaluation/evaluate.py (M2-5)."""

import importlib.util
from pathlib import Path

import pytest

from app.paths import REPO_ROOT, RULES_DIR


def _load_evaluate_module():
    path = REPO_ROOT / "evaluation" / "evaluate.py"
    spec = importlib.util.spec_from_file_location("evaluation_script", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


evaluate_mod = _load_evaluate_module()


def test_score_findings_computes_tp_fp_fn_precision_and_recall():
    expected = [
        ("vulnerable/python/sql.py", "sql-injection", 10),
        ("vulnerable/python/sql.py", "sql-injection", 20),
        ("vulnerable/javascript/xss.js", "cross-site-scripting", 5),
    ]
    actual = [
        ("vulnerable/python/sql.py", "sql-injection", 10),  # TP
        ("fixed/python/sql.py", "sql-injection", 8),  # FP
        ("vulnerable/javascript/xss.js", "cross-site-scripting", 5),  # TP
        ("fixed/c/buf.c", "buffer-overflow", 4),  # FP only
    ]

    metrics, total, fps, fns = evaluate_mod.score_findings(
        expected,
        actual,
        rule_ids=["sql-injection", "cross-site-scripting", "buffer-overflow", "open-redirect"],
    )
    by_rule = {m.rule_id: m for m in metrics}

    assert by_rule["sql-injection"].tp == 1
    assert by_rule["sql-injection"].fp == 1
    assert by_rule["sql-injection"].fn == 1
    assert by_rule["sql-injection"].precision == pytest.approx(0.5)
    assert by_rule["sql-injection"].recall == pytest.approx(0.5)

    assert by_rule["cross-site-scripting"].tp == 1
    assert by_rule["cross-site-scripting"].fp == 0
    assert by_rule["cross-site-scripting"].fn == 0
    assert by_rule["cross-site-scripting"].precision == pytest.approx(1.0)
    assert by_rule["cross-site-scripting"].recall == pytest.approx(1.0)

    assert by_rule["buffer-overflow"].tp == 0
    assert by_rule["buffer-overflow"].fp == 1
    assert by_rule["buffer-overflow"].fn == 0
    assert by_rule["buffer-overflow"].precision == pytest.approx(0.0)
    assert by_rule["buffer-overflow"].recall is None

    assert by_rule["open-redirect"].precision is None
    assert by_rule["open-redirect"].recall is None

    assert (total.tp, total.fp, total.fn) == (2, 2, 1)
    assert fps == [
        ("fixed/c/buf.c", "buffer-overflow", 4),
        ("fixed/python/sql.py", "sql-injection", 8),
    ]
    assert fns == [("vulnerable/python/sql.py", "sql-injection", 20)]


def test_evaluate_runs_against_samples_and_expected_yaml(tmp_path: Path):
    samples_dir = tmp_path / "samples"
    (samples_dir / "vulnerable" / "javascript").mkdir(parents=True)
    (samples_dir / "fixed" / "javascript").mkdir(parents=True)
    (samples_dir / "vulnerable" / "javascript" / "xss.js").write_text(
        "el.innerHTML = userInput; // VULNERABLE\n", encoding="utf-8"
    )
    (samples_dir / "fixed" / "javascript" / "xss.js").write_text(
        "el.textContent = userInput;\n", encoding="utf-8"
    )
    (samples_dir / "fixed" / "javascript" / "extra.js").write_text("const x = 1;\n", "utf-8")

    expected_path = tmp_path / "expected.yaml"
    expected_path.write_text(
        "samples:\n"
        "  - file: vulnerable/javascript/xss.js\n"
        "    findings:\n"
        "      - rule_id: cross-site-scripting\n"
        "        line: 1\n"
        "  - file: fixed/javascript/xss.js\n"
        "    findings: []\n",
        encoding="utf-8",
    )

    def fake_scan(files):
        return [(f.path, "cross-site-scripting", 1) for f in files if "innerHTML" in f.text]

    report = evaluate_mod.evaluate(
        samples_dir=samples_dir,
        expected_path=expected_path,
        rules_dir=RULES_DIR,
        scan_fn=fake_scan,
    )
    table = evaluate_mod.format_table(report)

    assert report.files_evaluated == 2
    assert report.unlisted_samples == ["fixed/javascript/extra.js"]
    assert report.total.tp == 1
    assert report.total.fp == 0
    assert report.total.fn == 0
    assert len(report.metrics) == 12
    assert "cross-site-scripting" in table
    assert "100.0%" in table
    assert "TOTAL" in table


def test_evaluate_raises_on_missing_sample_file(tmp_path: Path):
    samples_dir = tmp_path / "samples"
    samples_dir.mkdir()
    expected_path = tmp_path / "expected.yaml"
    expected_path.write_text(
        "samples:\n  - file: vulnerable/python/missing.py\n    findings: []\n",
        encoding="utf-8",
    )

    with pytest.raises(FileNotFoundError, match="missing.py"):
        evaluate_mod.evaluate(samples_dir=samples_dir, expected_path=expected_path)


def test_evaluation_only_uses_the_real_scanner(monkeypatch):
    # A second way to run the detectors could give numbers that the tool itself does not reach.
    def broken_scan(files):
        raise NotImplementedError

    monkeypatch.setattr(evaluate_mod.scanner, "scan", broken_scan)
    with pytest.raises(NotImplementedError):
        evaluate_mod.evaluate()


def test_all_samples_give_exactly_the_expected_findings():
    report = evaluate_mod.evaluate()
    assert report.files_evaluated >= 16
    assert report.unlisted_samples == []
    assert report.false_positives == []
    assert report.false_negatives == []


def test_cli_prints_table_for_all_12_types(capsys):
    exit_code = evaluate_mod.main([])
    captured = capsys.readouterr().out

    assert exit_code == 0
    for rule_id in evaluate_mod.load_rule_ids(RULES_DIR):
        assert rule_id in captured
    assert "TOTAL" in captured
