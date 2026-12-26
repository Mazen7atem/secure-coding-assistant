"""Finds detectors and loads rule files. Owner: Member 1."""

import importlib
import inspect
import pkgutil
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import ValidationError

from app import detectors
from app.contracts.detector import Detector
from app.contracts.models import Language, Rule
from app.paths import RULES_DIR


class RuleError(ValueError):
    """A rule file is broken. The message names the file."""


def load_rules(rules_dir: Path = RULES_DIR) -> dict[str, Rule]:
    """Load and validate every YAML rule. The keys are rule ids.

    Raises RuleError if one file is broken. The rules are part of our program, so a broken
    one is our mistake and must not be hidden.
    """
    rules = {path.stem: _load_rule(path) for path in sorted(rules_dir.glob("*.yaml"))}
    if not rules:
        raise RuleError(f"There are no rule files in {rules_dir}")
    return rules


def _load_rule(path: Path) -> Rule:
    try:
        # safe_load only builds simple values. yaml.load could run code from the file.
        rule = Rule.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
        raise RuleError(f"Cannot read the rule file {path.name}: {error}") from error
    except ValidationError as error:
        problems = "; ".join(
            f"{'.'.join(map(str, item['loc'])) or 'file'}: {item['msg']}" for item in error.errors()
        )
        raise RuleError(f"The rule file {path.name} is not valid: {problems}") from error
    if rule.id != path.stem:
        raise RuleError(f"The rule file {path.name} has the id '{rule.id}', not '{path.stem}'")
    return rule


@lru_cache(maxsize=1)
def _detector_classes() -> tuple[type[Detector], ...]:
    """Import every module in `detectors/` and collect the Detector classes in it."""
    found = []
    for info in pkgutil.walk_packages(detectors.__path__, f"{detectors.__name__}."):
        module = importlib.import_module(info.name)
        for _, cls in inspect.getmembers(module, inspect.isclass):
            # The module check skips classes that a module only imports.
            if (
                issubclass(cls, Detector)
                and not inspect.isabstract(cls)
                and cls.__module__ == module.__name__
            ):
                found.append(cls)
    return tuple(sorted(found, key=lambda cls: cls.rule_id))


def get_detectors(language: Language) -> list[Detector]:
    """Return one instance of every detector that supports this language."""
    return [cls() for cls in _detector_classes() if language in cls.languages]
