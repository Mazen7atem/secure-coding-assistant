"""The detector interface. Any change here needs the agreement of all three members."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from tree_sitter import Tree

from app.contracts.models import Language, RawFinding


@dataclass(frozen=True)
class SourceFile:
    """One parsed file. Detectors only read it."""

    path: str
    language: Language
    text: str
    tree: Tree


class Detector(ABC):
    """Finds one vulnerability type.

    A detector must work alone: it needs a SourceFile and nothing else. Using the taint
    tracking in `engine/taint.py` is optional. It must never execute the code it scans.
    """

    rule_id: ClassVar[str]
    """The `id` in the rule's YAML file, such as "sql-injection"."""

    languages: ClassVar[frozenset[Language]]
    """The languages this detector can scan."""

    @abstractmethod
    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        """Return every finding in this file, or an empty list."""
