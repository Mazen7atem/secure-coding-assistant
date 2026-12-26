"""SQL injection (CWE-89). Owner: Member 1.

Reports untrusted data that is part of the SQL text. Data that is passed separately, as in
`execute("... WHERE id = ?", (user_id,))`, is safe, so only the first argument counts.
"""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding
from app.detectors.python._helpers import (
    LOCAL_SOURCES,
    WEB_SOURCES,
    finding_from_flow,
    is_plain_wrapper,
)
from app.engine.taint import TaintSpec, find_flows

SPEC = TaintSpec(
    sources=WEB_SOURCES | LOCAL_SOURCES,
    sinks={
        "*.execute": (0, "sql", "query", "statement", "operation"),
        "*.executemany": (0, "sql", "query", "statement", "operation"),
        "*.executescript": (0, "sql_script"),
        "*.raw": (0, "raw_query"),  # Django: User.objects.raw(...)
        "*.read_sql": (0, "sql"),  # pandas
        "*.read_sql_query": (0, "sql"),
    },
    # psycopg can build SQL text safely.
    sanitizers=frozenset({"*.Identifier", "*.Literal"}),
    # SQLAlchemy: text(query) is still the same SQL text.
    carriers=frozenset({"sqlalchemy.text", "sqlalchemy.sql.text", "db.text"}),
    parameters_are_sources=True,
)


class SqlInjectionDetector(Detector):
    rule_id = "sql-injection"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        return [
            finding_from_flow(self.rule_id, source_file, flow)
            for flow in find_flows(source_file, SPEC)
            if not is_plain_wrapper(flow)
        ]
