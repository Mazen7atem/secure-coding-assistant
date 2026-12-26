"""Finds detectors and loads rule files. Owner: Member 1."""

from pathlib import Path

from app.contracts.detector import Detector
from app.contracts.models import Language, Rule
from app.paths import RULES_DIR


def load_rules(rules_dir: Path = RULES_DIR) -> dict[str, Rule]:
    """Load and validate every YAML rule. The keys are rule ids."""
    # TODO(M1-2): implement with yaml.safe_load and Rule.model_validate.
    raise NotImplementedError("TODO(M1-2): rule loader")


def get_detectors(language: Language) -> list[Detector]:
    """Return one instance of every detector that supports this language."""
    # TODO(M1-2): implement.
    raise NotImplementedError("TODO(M1-2): detector registry")
