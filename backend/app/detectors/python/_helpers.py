"""Shared parts of the Python detectors. Owner: Member 1."""

from tree_sitter import Node

from app.contracts.detector import SourceFile
from app.contracts.models import RawFinding
from app.engine.names import full_name, split_name
from app.engine.nodes import make_finding, node_text
from app.engine.taint import TaintFlow

# Data from a web request, in Flask, Django, FastAPI and Starlette.
WEB_SOURCES = frozenset(
    f"request.{name}"
    for name in (
        "args", "form", "values", "json", "get_json", "data", "get_data", "cookies", "headers",
        "files", "view_args", "query_string", "path", "url", "stream",
        "GET", "POST", "FILES", "COOKIES", "META", "body",
        "query_params", "path_params",
    )
)  # fmt: skip
# Data from the person who runs the program.
LOCAL_SOURCES = frozenset({"input()", "sys.argv", "sys.stdin"})


def finding_from_flow(rule_id: str, source_file: SourceFile, flow: TaintFlow) -> RawFinding:
    return make_finding(
        rule_id=rule_id,
        source_file=source_file,
        node=flow.sink,
        confidence=flow.confidence,
        trace=flow.trace,
    )


def is_plain_wrapper(flow: TaintFlow) -> bool:
    """A helper that only passes its parameter on, such as `def run(sql): db.execute(sql)`.

    The helper is not the problem: the code that calls it builds the text. Without this
    check we would report almost every database class.
    """
    return flow.from_parameter and not flow.in_text


def called_function(call: Node, aliases: dict[str, str]) -> str:
    """The full name of the function that is called, such as "subprocess.run"."""
    return full_name(split_name(call.child_by_field_name("function"))[0], aliases)


def get_argument(call: Node, position: int | None, keyword: str) -> Node | None:
    """Find an argument by its position or its keyword."""
    arguments = call.child_by_field_name("arguments")
    values = [child for child in arguments.named_children if child.type != "comment"]
    for value in values:
        if (
            value.type == "keyword_argument"
            and node_text(value.child_by_field_name("name")) == keyword
        ):
            return value.child_by_field_name("value")
    if position is not None and position < len(values):
        value = values[position]
        if value.type not in {"keyword_argument", "dictionary_splat", "list_splat"}:
            return value
    return None
