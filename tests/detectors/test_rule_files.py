"""Checks that rule files, detectors and the rule fixture agree with each other."""

import importlib
import inspect
import json
import pkgutil

import pytest
import yaml

from app import detectors
from app.contracts.detector import Detector
from app.contracts.models import Rule, RuleSummary
from app.paths import FIXTURES_DIR, RULES_DIR

RULES = {
    path.stem: Rule.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    for path in sorted(RULES_DIR.glob("*.yaml"))
}


def find_detector_classes() -> dict[str, type[Detector]]:
    found = {}
    for info in pkgutil.walk_packages(detectors.__path__, f"{detectors.__name__}."):
        module = importlib.import_module(info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if issubclass(cls, Detector) and cls.__module__ == module.__name__:
                assert cls.rule_id not in found, f"two detectors use {cls.rule_id}"
                found[cls.rule_id] = cls
    return found


def test_there_are_at_least_ten_vulnerability_types():
    assert len(RULES) >= 10


@pytest.mark.parametrize("file_name", RULES)
def test_rule_id_matches_its_file_name(file_name):
    assert RULES[file_name].id == file_name


def test_every_rule_has_one_detector_for_the_same_languages():
    languages_by_detector = {
        rule_id: set(cls.languages) for rule_id, cls in find_detector_classes().items()
    }
    assert languages_by_detector == {rule.id: set(rule.examples) for rule in RULES.values()}


def test_rule_fixture_matches_the_rule_files():
    fixture = json.loads((FIXTURES_DIR / "sample_rules.json").read_bytes())
    from_fixture = {item["id"]: RuleSummary.model_validate(item) for item in fixture}
    from_yaml = {
        rule.id: RuleSummary(
            languages=list(rule.examples),
            **rule.model_dump(include={"id", "name", "cwe", "owasp", "severity"}),
        )
        for rule in RULES.values()
    }
    assert from_fixture == from_yaml
