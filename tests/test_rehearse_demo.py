"""Tests for the demo rehearsal in evaluation/rehearse_demo.py (ALL-4)."""

import importlib
import shutil

import pytest

from app.paths import REPO_ROOT

SAMPLE = "python/sql_injection.py"


@pytest.fixture
def demo(monkeypatch):
    monkeypatch.syspath_prepend(REPO_ROOT / "evaluation")
    return importlib.import_module("rehearse_demo")


@pytest.fixture
def copied_samples(tmp_path):
    """One pair of samples in a temporary folder, so that a test can change them."""
    for folder in ("vulnerable", "fixed"):
        target = tmp_path / folder / SAMPLE
        target.parent.mkdir(parents=True)
        shutil.copy(REPO_ROOT / "samples" / folder / SAMPLE, target)
    expected = tmp_path / "expected.yaml"
    expected.write_text(
        f"samples:\n  - file: vulnerable/{SAMPLE}\n"
        "    findings:\n      - rule_id: sql-injection\n        line: 12\n",
        encoding="utf-8",
    )
    return tmp_path


def rehearse_copy(demo, folder, rule_ids=("sql-injection",)):
    return demo.rehearse(folder, folder / "expected.yaml", list(rule_ids))


def test_every_sample_in_the_repository_is_ready_for_the_demo(demo):
    steps = [step for step in demo.rehearse() if step.sample != "-"]
    assert steps
    assert {step.sample: step.problems for step in steps if step.problems} == {}


def test_a_correct_pair_has_no_problems(demo, copied_samples):
    (step,) = rehearse_copy(demo, copied_samples)
    assert step.problems == []
    assert [finding["line"] for finding in step.findings] == [12]


def test_a_type_without_a_sample_is_not_ready(demo, copied_samples):
    steps = rehearse_copy(demo, copied_samples, ["sql-injection", "format-string"])
    assert [(step.rule_id, step.problems) for step in steps] == [
        ("sql-injection", []),
        ("format-string", ["there is no sample yet"]),
    ]


def test_a_fixed_sample_that_is_not_fixed_is_a_problem(demo, copied_samples):
    shutil.copy(copied_samples / "vulnerable" / SAMPLE, copied_samples / "fixed" / SAMPLE)
    (step,) = rehearse_copy(demo, copied_samples)
    assert len(step.problems) == 2
    assert "still has" in step.problems[0]
    assert "comparison" in step.problems[1]


def test_a_missed_vulnerability_is_a_problem(demo, copied_samples):
    shutil.copy(copied_samples / "fixed" / SAMPLE, copied_samples / "vulnerable" / SAMPLE)
    (step,) = rehearse_copy(demo, copied_samples)
    assert step.problems[0].startswith("expected")


def test_a_missing_fixed_sample_is_a_problem(demo, copied_samples):
    (copied_samples / "fixed" / SAMPLE).unlink()
    (step,) = rehearse_copy(demo, copied_samples)
    assert step.problems == ["the fixed sample is missing"]


@pytest.mark.parametrize(("problems", "exit_code"), [([], 0), (["there is no sample yet"], 1)])
def test_the_exit_code_shows_if_the_demo_is_ready(demo, monkeypatch, capsys, problems, exit_code):
    step = demo.DemoStep("sql-injection", SAMPLE, problems)
    monkeypatch.setattr(demo, "rehearse", lambda: [step])
    assert demo.main([]) == exit_code
    assert f"{1 - exit_code} of 1 vulnerability types are ready" in capsys.readouterr().out
