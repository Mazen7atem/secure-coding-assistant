"""Shared data models. Any change here needs the agreement of all three members.

Position convention, used everywhere (detectors, API, web page):
`line`, `column` and `end_line` start at 1, and `column` counts characters.
tree-sitter starts at 0 and counts columns in UTF-8 bytes, so convert its values.
"""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Contract(BaseModel):
    """Base for all shared models. An unknown field is an error, so typos fail early."""

    model_config = ConfigDict(extra="forbid")


class Language(StrEnum):
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    C = "c"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class LanguageInfo(Contract):
    """One supported language, as returned by GET /api/languages."""

    id: Language
    name: str
    extensions: list[str]


LANGUAGES: tuple[LanguageInfo, ...] = (
    LanguageInfo(id=Language.PYTHON, name="Python", extensions=[".py"]),
    LanguageInfo(id=Language.JAVASCRIPT, name="JavaScript", extensions=[".js", ".mjs", ".cjs"]),
    LanguageInfo(id=Language.C, name="C", extensions=[".c", ".h"]),
)


class InputFile(Contract):
    """One file to scan. The API builds these and passes them to the scanner."""

    path: str = Field(description="Path shown to the user, relative to the project root")
    language: Language
    text: str


class CodeExample(Contract):
    vulnerable: str
    fixed: str


class RuleSummary(Contract):
    """One entry of GET /api/rules."""

    id: str
    name: str
    cwe: str = Field(pattern=r"^CWE-\d+$")
    owasp: str | None = Field(description="OWASP Top 10:2025 category; null if there is none")
    severity: Severity
    languages: list[Language]


class Rule(Contract):
    """The content of one YAML file in `rules/`."""

    id: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    name: str
    cwe: str = Field(pattern=r"^CWE-\d+$")
    owasp: str | None = Field(description="OWASP Top 10:2025 category; null if there is none")
    severity: Severity
    explanation: str
    danger: str
    recommendation: str
    examples: dict[Language, CodeExample] = Field(min_length=1)


class TraceStep(Contract):
    """One step on the path from the untrusted source to the dangerous sink."""

    line: int = Field(ge=1)
    description: str


class RawFinding(Contract):
    """What a detector returns: where the problem is, without the rule text."""

    rule_id: str
    file: str
    line: int = Field(ge=1)
    column: int = Field(ge=1)
    end_line: int = Field(ge=1)
    snippet: str
    confidence: Confidence
    trace: list[TraceStep] = Field(
        default_factory=list, description="Source first, sink last; empty if there is no data flow"
    )


class Finding(RawFinding):
    """A RawFinding merged with its rule text. The scanner builds these."""

    id: str = Field(description="Unique inside one scan")
    name: str
    cwe: str
    owasp: str | None
    severity: Severity
    explanation: str
    danger: str
    recommendation: str
    vulnerable_example: str
    fixed_example: str


class ScanError(Contract):
    """A problem that did not stop the scan, such as a file that could not be parsed."""

    file: str | None = None
    message: str


class ScanResult(Contract):
    id: str
    created_at: datetime
    files_scanned: int = Field(ge=0)
    findings: list[Finding]
    counts_by_severity: dict[Severity, int]
    errors: list[ScanError]
    mock: bool = Field(default=False, description="True while the data comes from fixtures/")


class CompareResult(Contract):
    """`fixed` holds findings of the earlier scan; the other two hold the later scan's."""

    fixed: list[Finding]
    remaining: list[Finding]
    new: list[Finding]
    mock: bool = Field(default=False, description="True while the data comes from fixtures/")
