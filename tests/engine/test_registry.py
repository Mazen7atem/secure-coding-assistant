"""Tests for the rule loader and the detector registry (M1-2)."""

import pytest

from app.contracts.models import Language, Severity
from app.engine.registry import RuleError, get_detectors, load_rules
from app.paths import RULES_DIR

VALID_RULE = """
id: my-rule
name: My rule
cwe: CWE-1
owasp: null
severity: low
explanation: What is wrong.
danger: What can happen.
recommendation: What to do.
examples:
  python:
    vulnerable: bad()
    fixed: good()
"""


def test_all_rules_load():
    rules = load_rules()
    assert len(rules) == 12
    assert set(rules) == {path.stem for path in RULES_DIR.glob("*.yaml")}
    assert all(rule.id == rule_id for rule_id, rule in rules.items())


def test_a_valid_rule_loads(tmp_path):
    (tmp_path / "my-rule.yaml").write_text(VALID_RULE, encoding="utf-8")
    assert load_rules(tmp_path)["my-rule"].severity is Severity.LOW


@pytest.mark.parametrize(
    "content",
    [
        "id: [not closed",
        "",
        "just text",
        VALID_RULE.replace("severity: low", "severity: huge"),
        VALID_RULE.replace("danger:", "dangre:"),
        VALID_RULE.replace("id: my-rule", "id: other-rule"),
        VALID_RULE + "extra: !!python/object/apply:os.getcwd []\n",
        b"name: \xff\xfe",
    ],
    ids=[
        "bad-yaml",
        "empty",
        "not-a-mapping",
        "bad-value",
        "typo",
        "wrong-id",
        "python-object",
        "not-utf-8",
    ],
)
def test_a_broken_rule_file_is_named_in_the_error(tmp_path, content):
    data = content if isinstance(content, bytes) else content.encode()
    (tmp_path / "my-rule.yaml").write_bytes(data)
    with pytest.raises(RuleError, match=r"my-rule\.yaml"):
        load_rules(tmp_path)


def test_a_folder_without_rules_is_an_error(tmp_path):
    with pytest.raises(RuleError, match="no rule files"):
        load_rules(tmp_path)


@pytest.mark.parametrize(
    ("language", "rule_ids"),
    [
        (
            Language.PYTHON,
            {
                "hardcoded-credentials",
                "insecure-deserialization",
                "os-command-injection",
                "path-traversal",
                "sql-injection",
            },
        ),
        (
            Language.JAVASCRIPT,
            {
                "code-injection",
                "cross-site-scripting",
                "hardcoded-credentials",
                "open-redirect",
                "weak-cryptography",
            },
        ),
        (
            Language.C,
            {
                "buffer-overflow",
                "format-string",
                "hardcoded-credentials",
                "improper-input-validation",
            },
        ),
    ],
)
def test_each_language_gets_its_detectors(language, rule_ids):
    detectors = get_detectors(language)
    assert {detector.rule_id for detector in detectors} == rule_ids
    assert len(detectors) == len(rule_ids)
