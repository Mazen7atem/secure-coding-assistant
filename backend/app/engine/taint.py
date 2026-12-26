"""Taint tracking inside one function. Owner: Member 1.

"Taint" means: this data comes from outside, and an attacker may control it. We follow it
from a source (such as `request.args`) to a sink (such as `cursor.execute`).

How it works:

- Each function is read alone, from top to bottom. So a variable in one function never
  affects a variable with the same name in another function.
- `_state` holds the tainted variables at the current statement. An assignment adds a
  variable, or removes it when the new value is clean.
- Each branch of an `if` starts with the same state. After the `if`, a variable is tainted
  if it is tainted at the end of any branch that continues.
- A sanitizer returns clean data. A check such as `if name not in ALLOWED: return` also
  makes the variable clean after it.

Members 2 and 3: call `find_flows` with a `TaintSpec`. docs/adding-a-rule.md has an example.
"""

import re
from collections.abc import Generator, Iterable, Mapping
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from app.contracts.detector import SourceFile
from app.contracts.models import Confidence, TraceStep
from app.engine import carriers
from app.engine.names import (
    MEMBER_FIELDS,
    NAME_TYPES,
    UNKNOWN,
    find_match,
    full_name,
    import_aliases,
    split_name,
)
from app.engine.nodes import node_text, walk

ANY_ARGUMENT: tuple[int | str, ...] = ()
RECEIVER = "<receiver>"

MAX_TRACE_STEPS = 30
MAX_LABEL_LENGTH = 80
# A loop body is read twice, because its end can affect its start. Loops inside loops would
# double the work each time, so deeper ones are read once.
MAX_DOUBLE_LOOPS = 3
MAX_CONDITION_DEPTH = 50
MAX_NAME_PARTS = 20


@dataclass(frozen=True)
class TaintSpec:
    """What counts as a source, a sanitizer and a sink for one vulnerability.

    Function names are full names ("os.system") or methods of any object ("*.execute").
    Python imports are resolved: "subprocess.run" also fits `from subprocess import run`.
    """

    sources: frozenset[str]
    """Names that hold untrusted data, such as "request.args". Everything read from them is
    also untrusted. A function that returns untrusted data has brackets: "input()"."""

    sinks: Mapping[str, tuple[int | str, ...]]
    """The dangerous functions, and which arguments are dangerous: a position (from 0), a
    keyword name, RECEIVER for the object itself, or ANY_ARGUMENT. In JavaScript, a
    property such as "*.innerHTML" is a sink when something is assigned to it."""

    sanitizers: frozenset[str] = frozenset()
    """Functions that return safe data."""

    carriers: frozenset[str] = frozenset()
    """More functions whose result still contains the data, next to engine/carriers.py."""

    guards: frozenset[str] = frozenset()
    """Checks that make a variable safe when they are true, such as "*.is_relative_to"."""

    normalizers: frozenset[str] = frozenset()
    """If this is not empty, a guard only counts for data that went through one of these."""

    filled_arguments: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    """Functions that write untrusted data into an argument: {"fgets": (0,)} in C."""

    parameters_are_sources: bool = False
    """Also follow the parameters of every function, with medium confidence. Parameters of
    a Python web route are always sources, because they come from the URL."""


@dataclass(frozen=True)
class TaintFlow:
    """Untrusted data that reached a sink."""

    sink: Node
    trace: list[TraceStep]
    confidence: Confidence
    """HIGH, or MEDIUM if it starts at an ordinary parameter or passed an unknown function."""

    from_parameter: bool
    """It starts at a parameter of a function that is not a web route."""

    in_text: bool
    """The data was joined into a longer text, such as an SQL query."""


def find_flows(source_file: SourceFile, spec: TaintSpec) -> list[TaintFlow]:
    """Return every path from a source to a sink that no sanitizer interrupts.

    The flows are in the order of the source code, with at most one for each sink.
    """
    root = source_file.tree.root_node
    aliases = import_aliases(root, source_file.language)
    flows: dict[int, TaintFlow] = {}
    decorators: dict[int, list[Node]] = {}

    for node in walk(root):
        if node.type == "decorated_definition":
            definition = node.child_by_field_name("definition")
            decorators[definition.id] = [c for c in node.children if c.type == "decorator"]
        if node == root or node.type in FUNCTION_TYPES:
            tracker = _FunctionTracker(spec, aliases, flows)
            tracker.run(node, decorators.get(node.id, []))

    return sorted(flows.values(), key=lambda flow: flow.sink.start_byte)


# --- The parts of the three grammars that we need -------------------------------------------

FUNCTION_TYPES = frozenset(
    {
        "function_definition", "lambda",  # Python, and C for the first one
        "function_declaration", "function_expression", "arrow_function", "method_definition",
        "generator_function", "generator_function_declaration",
    }
)  # fmt: skip
CALL_TYPES = frozenset({"call", "call_expression", "new_expression"})
ASSIGNMENT_TYPES = frozenset(
    {
        "assignment", "augmented_assignment", "named_expression",  # Python
        "variable_declarator", "assignment_expression", "augmented_assignment_expression",
        "init_declarator",  # C
    }
)  # fmt: skip
LOOP_TYPES = frozenset({"for_statement", "while_statement", "do_statement", "for_in_statement"})
SWITCH_TYPES = frozenset({"switch_statement", "match_statement"})
CASE_TYPES = frozenset({"case_clause", "switch_case", "switch_default", "case_statement"})
HANDLER_TYPES = frozenset({"except_clause", "except_group_clause", "catch_clause"})
COMPREHENSION_TYPES = frozenset(
    {
        "list_comprehension", "set_comprehension", "dictionary_comprehension",
        "generator_expression",
    }
)  # fmt: skip
STRING_TYPES = frozenset({"string", "string_literal", "char_literal", "template_string"})
CONSTANT_TYPES = STRING_TYPES | {"integer", "float", "number", "number_literal", "true", "false"}
COLLECTION_TYPES = frozenset({"expression_list", "tuple", "list", "array"})
PATTERN_TYPES = frozenset(
    {"pattern_list", "tuple_pattern", "list_pattern", "array_pattern", "object_pattern"}
)
COMPARISONS = frozenset(
    {"==", "===", "!=", "!==", "<", ">", "<=", ">=", "in", "instanceof", "is", "not in", "is not"}
)

ROUTE_DECORATOR = re.compile(
    r"@\s*[\w.]+\.(route|get|post|put|patch|delete|websocket|api_route)\s*\("
)
# Flask converts `<int:user_id>`, and FastAPI converts `user_id: int`.
CONVERTED_IN_ROUTE = re.compile(r"<\s*(?:int|float|uuid)(?:\([^)]*\))?\s*:\s*(\w+)\s*>")
SAFE_ANNOTATION = re.compile(
    r"(typing\.)?(Optional\[)?(int|float|bool|(uuid\.)?UUID|(datetime\.)?(date|datetime)|Decimal|"
    r"Request|Response|Session|AsyncSession|BackgroundTasks)\]?(\s*\|\s*None)?"
)


@dataclass(frozen=True)
class _Taint:
    """One step of a trace, linked to the step before it."""

    line: int
    description: str
    previous: "_Taint | None" = None
    steps: int = 1
    from_parameter: bool = False
    certain: bool = True
    in_text: bool = False
    joined_now: bool = False  # joined into a text since the last step
    normalized: bool = False

    def step(self, line: int, description: str) -> "_Taint":
        if self.steps >= MAX_TRACE_STEPS:
            return replace(self, joined_now=False)
        return replace(
            self,
            line=line,
            description=description,
            previous=self,
            steps=self.steps + 1,
            joined_now=False,
        )

    def joined(self) -> "_Taint":
        # Joining something to a checked path makes it unchecked again.
        return replace(self, in_text=True, joined_now=True, normalized=False)

    def trace(self) -> list[TraceStep]:
        steps = []
        taint: _Taint | None = self
        while taint is not None:
            steps.append(TraceStep(line=taint.line, description=taint.description))
            taint = taint.previous
        return steps[::-1]

    @property
    def strength(self) -> tuple[bool, bool, bool, bool]:
        return not self.normalized, not self.from_parameter, self.certain, self.in_text


def _strongest(taints: Iterable[_Taint | None]) -> _Taint | None:
    """Pick the taint that is the clearest problem, or None if all are clean."""
    return max((t for t in taints if t is not None), key=lambda t: t.strength, default=None)


_State = dict[str, _Taint]
_End = tuple[_State, bool]  # the state at the end of a branch, and if the code continues
_Visit = Generator[Node, _Taint | None, _Taint | None]


class _FunctionTracker:
    """Reads one function, or the code outside all functions.

    Each `_visit_...` method handles one kind of node and returns the taint of its value.
    `taint = yield node` means "visit this node and give me its taint". `_run` keeps the
    unfinished visits in a list. Normal recursion would fail on deeply nested code.
    """

    def __init__(
        self, spec: TaintSpec, aliases: dict[str, str], flows: dict[int, TaintFlow]
    ) -> None:
        self._spec = spec
        self._aliases = aliases
        self._flows = flows
        self._state: _State = {}
        self._continues = True
        self._jumps: list[list[_End]] = []  # `break` and `continue` of each open loop
        names = [name for name in spec.sources if not name.endswith("()")]
        self._source_functions = {name[:-2] for name in spec.sources if name.endswith("()")}
        self._source_pattern = (
            re.compile(rf"(?:^|\.)(?:{'|'.join(map(re.escape, names))})(?:\.|$)") if names else None
        )
        self._carriers = carriers.CARRIERS | spec.carriers

    def run(self, scope: Node, decorators: list[Node]) -> None:
        if scope.type in FUNCTION_TYPES:
            self._add_parameters(scope, [node_text(decorator) for decorator in decorators])
            scope = scope.child_by_field_name("body")
            if scope is None:
                return
            if scope.type in FUNCTION_TYPES:  # `a => b => ...`: the inner one has its own turn
                return
        self._run(scope)

    def _run(self, root: Node) -> None:
        visits = [self._visit(root)]
        result: _Taint | None = None
        while visits:
            try:
                child = visits[-1].send(result)
            except StopIteration as finished:
                visits.pop()
                result = finished.value
                continue
            if child.type in NAME_TYPES:  # a shortcut for the most common node
                result = self._read_name(child)
            elif child.child_count == 0:
                result = None
            else:
                visits.append(self._visit(child))
                result = None

    def _visit(self, node: Node) -> _Visit:
        kind = node.type
        if kind in CALL_TYPES:
            return self._visit_call(node)
        if kind in MEMBER_FIELDS:
            return self._visit_member(node)
        if kind in ASSIGNMENT_TYPES:
            return self._visit_assignment(node)
        if kind in LOOP_TYPES:
            return self._visit_loop(node)
        if kind in CASE_TYPES:
            return self._visit_case(node)
        if kind in COMPREHENSION_TYPES:
            return self._visit_comprehension(node)
        if kind in SWITCH_TYPES:
            return self._visit_switch(node)
        method = self._METHODS.get(kind)
        return method(self, node) if method else self._visit_children(node)

    # --- Values ------------------------------------------------------------------------------

    def _visit_children(self, node: Node) -> _Visit:
        """The normal case: a value is tainted if one of its parts is tainted."""
        taints = []
        for child in node.named_children:
            taints.append((yield child))
        return _strongest(taints)

    def _visit_nothing(self, node: Node) -> _Visit:
        """Nested functions have their own turn, and imports hold no data."""
        return None
        yield

    def _visit_clean(self, node: Node) -> _Visit:
        """The result is true, false or a number, but a part can still contain a sink."""
        yield from self._visit_children(node)
        return None

    def _visit_operator(self, node: Node) -> _Visit:
        taint = yield from self._visit_children(node)
        operator = node_text(node.child_by_field_name("operator"))
        if taint is None or operator in COMPARISONS:
            return None
        return taint if operator in {"||", "&&", "??"} else taint.joined()

    def _visit_not(self, node: Node) -> _Visit:
        taint = yield from self._visit_children(node)
        operator = node_text(node.child_by_field_name("operator"))
        return None if operator in {"!", "typeof", "delete", "void"} else taint

    def _visit_text(self, node: Node) -> _Visit:
        """An f-string or a template string. A plain string has no tainted parts."""
        taint = yield from self._visit_children(node)
        return taint.joined() if taint else None

    def _visit_keyword(self, node: Node) -> _Visit:
        return (yield node.child_by_field_name("value"))

    def _visit_subscript(self, node: Node) -> _Visit:
        """`ALLOWED[name]` is clean: only the object counts, not the index."""
        value = node.child_by_field_name(
            {"subscript": "value", "subscript_expression": "object"}[node.type]
        ) or node.child_by_field_name("argument")
        taint = yield value
        for child in node.named_children:
            if child != value:
                yield child
        if self._is_source(split_name(value)[0]):
            return self._new_source(node)
        return taint

    def _visit_member(self, node: Node) -> _Visit:
        name, base = split_name(node)
        if base is None:
            return self._read_name(node, name)
        return (yield base)

    def _visit_conditional(self, node: Node) -> _Visit:
        """`a if condition else b` in Python, and `condition ? a : b`."""
        if node.child_by_field_name("condition") is not None:
            condition, yes, no = (
                node.child_by_field_name(name)
                for name in ("condition", "consequence", "alternative")
            )
        else:
            yes, condition, no = [c for c in node.named_children if c.type != "comment"][:3]
        yield condition
        when_true, when_false = self._checked_names(condition)
        before = self._state
        taints = []
        for part, checked in ((yes, when_true), (no, when_false)):
            self._state = dict(before)
            self._trust(checked)
            if part is not None:  # C allows `a ?: b`
                taints.append((yield part))
        self._state = before
        return _strongest(taints)

    def _visit_comprehension(self, node: Node) -> _Visit:
        """`[f(x) for x in names if x in ALLOWED]`: read the loop first, then `f(x)`."""
        outside = self._state
        self._state = dict(outside)
        body = node.child_by_field_name("body")
        for child in node.named_children:
            if child.type == "for_in_clause":
                taint = yield child.child_by_field_name("right")
                self._assign(child.child_by_field_name("left"), taint)
            elif child != body:
                yield child
                if child.type == "if_clause" and child.named_children:
                    self._trust(self._checked_names(child.named_children[0])[0])
        taint = yield body
        self._state = outside
        return taint

    def _visit_call(self, node: Node) -> _Visit:
        function = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        short_name, _ = split_name(function)
        name = full_name(short_name, self._aliases)

        # `name.strip` is tainted if `name` is. A plain function name holds no data.
        receiver = None if function.type in NAME_TYPES else (yield function)
        arguments: list[tuple[int | str, Node, _Taint | None]] = []
        for position, argument in enumerate(_argument_nodes(node)):
            key = node_text(argument.child_by_field_name("name"))
            is_keyword = argument.type == "keyword_argument"
            arguments.append((key if is_keyword else position, argument, (yield argument)))

        self._check_sink(node, name, function, receiver, arguments)
        tainted = _strongest(taint for _, _, taint in arguments)
        self._write_to_arguments(node, name, function, arguments, tainted)

        if find_match(name, self._spec.sanitizers) or _converts_to_number(node):
            return None
        if find_match(name, self._source_functions) or self._is_source(short_name):
            return self._new_source(node)
        if find_match(name, self._spec.normalizers):
            data = receiver or tainted
            return replace(data, normalized=True) if data else None
        if find_match(name, carriers.TEXT_BUILDERS):
            data = _strongest((receiver, tainted))
            return data.joined() if data else None
        if receiver is not None:
            return receiver
        if tainted is None or name in carriers.CLEANERS:
            return None
        if find_match(name, self._carriers):
            return tainted
        # We do not look inside other functions. For `helper(data)` we expect that the
        # result still holds the data, but we are not certain. For `settings.get(data)` we
        # expect a lookup, which returns something else.
        first_part = short_name.partition(".")[0]
        if "." not in short_name or first_part in self._aliases:
            label = _label(function)
            step = tainted.step(_line(node), f"Passed through {label}(), which is not checked")
            return replace(step, certain=False)
        return None

    # --- Statements --------------------------------------------------------------------------

    def _visit_assignment(self, node: Node) -> _Visit:
        fields = ("left", "name", "declarator")
        target = next(filter(None, map(node.child_by_field_name, fields)))
        value = node.child_by_field_name("right") or node.child_by_field_name("value")
        if value is None:  # `name: str` or `let name;`
            return None

        operator = node_text(node.child_by_field_name("operator"))
        if node.type.startswith("augmented") or operator not in {"", "=", ":="}:
            taint = _strongest([(yield target), (yield value)])  # `query += name`
            taint = taint.joined() if taint else None
            self._assign(target, taint)
        elif (
            target.type in PATTERN_TYPES
            and value.type in COLLECTION_TYPES
            and target.named_child_count == value.named_child_count
        ):
            taints = []  # `a, b = b, a`: read all values before the first assignment
            for part in value.named_children:
                taints.append((yield part))
            for part, part_taint in zip(target.named_children, taints, strict=True):
                self._assign(part, part_taint)
            taint = _strongest(taints)
        else:
            taint = yield value
            self._assign(target, taint)

        if taint is not None and target.type in MEMBER_FIELDS:
            property_name = split_name(target)[0]
            if find_match(property_name, self._spec.sinks):
                self._add_flow(node, taint, node_text(target))
        return taint

    def _visit_as_pattern(self, node: Node) -> _Visit:
        """`with open(name) as file`."""
        value, *rest = node.named_children
        taint = yield value
        for target in rest:
            for name in target.named_children:
                self._assign(name, taint)
        return taint

    def _visit_if(self, node: Node) -> _Visit:
        ends: list[_End] = []
        others = node.children_by_field_name("alternative")
        for branch in (node, *(other for other in others if other.type == "elif_clause")):
            condition = branch.child_by_field_name("condition")
            yield condition
            when_true, when_false = self._checked_names(condition)
            before, continued = dict(self._state), self._continues
            self._trust(when_true)
            yield branch.child_by_field_name("consequence")
            ends.append((self._state, self._continues))
            self._state, self._continues = before, continued
            self._trust(when_false)
        for other in others:
            if other.type != "elif_clause":
                yield other
        ends.append((self._state, self._continues))
        self._merge(ends)
        return None

    def _visit_loop(self, node: Node) -> _Visit:
        body = node.child_by_field_name("body")
        after_loop = node.child_by_field_name("alternative")
        target = node.child_by_field_name("left")
        condition = node.child_by_field_name("condition")
        when_false: set[str] = set()
        self._jumps.append([])

        for _ in range(2 if len(self._jumps) <= MAX_DOUBLE_LOOPS else 1):
            before = dict(self._state)
            taint = None
            for child in node.named_children:
                if child not in (body, after_loop, target):
                    taint = yield child
            if target is not None:
                self._assign(target, taint)
            if condition is not None:
                when_true, when_false = self._checked_names(condition)
                self._trust(when_true)
            yield body
            self._merge([(before, True), (self._state, self._continues)])
            if self._state.keys() == before.keys():
                break

        self._trust(when_false)
        self._merge([(self._state, True), *((state, True) for state, _ in self._jumps.pop())])
        if after_loop is not None:
            yield after_loop
        return None

    def _visit_switch(self, node: Node) -> _Visit:
        self._jumps.append([])
        yield from self._visit_children(node)
        self._merge([(self._state, True), *((state, True) for state, _ in self._jumps.pop())])
        return None

    def _visit_case(self, node: Node) -> _Visit:
        """A case may be skipped, so the state before it also stays possible."""
        before = dict(self._state)
        yield from self._visit_children(node)
        self._merge([(before, True), (self._state, self._continues)])
        return None

    def _visit_try(self, node: Node) -> _Visit:
        before = dict(self._state)
        yield node.child_by_field_name("body")
        others = [child for child in node.named_children if child.type != "comment"][1:]
        # The error can happen at any line of the body.
        at_error = _merge_states([before, self._state])
        for child in others:
            if child.type == "else_clause":
                yield child
        ends = [(self._state, self._continues)]
        for child in others:
            if child.type in HANDLER_TYPES:
                self._state, self._continues = dict(at_error), True
                yield child
                ends.append((self._state, self._continues))
        self._merge(ends)
        for child in others:
            if child.type == "finally_clause":
                yield child
        return None

    def _visit_exit(self, node: Node) -> _Visit:
        """`return` and `raise`."""
        yield from self._visit_children(node)
        self._continues = False
        return None

    def _visit_jump(self, node: Node) -> _Visit:
        """`break` and `continue`: the current state is possible after the loop."""
        if self._jumps:
            self._jumps[-1].append((dict(self._state), True))
        self._continues = False
        return None
        yield

    def _visit_expression_statement(self, node: Node) -> _Visit:
        yield from self._visit_children(node)
        for child in node.named_children[:1]:
            if child.type in CALL_TYPES:
                function = child.child_by_field_name("function")
                if function is not None:
                    name = full_name(split_name(function)[0], self._aliases)
                    if name in carriers.STOPPING_FUNCTIONS:
                        self._continues = False
        return None

    _METHODS = {
        **dict.fromkeys(FUNCTION_TYPES, _visit_nothing),
        "import_statement": _visit_nothing,
        "import_from_statement": _visit_nothing,
        "comment": _visit_nothing,
        "sizeof_expression": _visit_nothing,
        "comparison_operator": _visit_clean,
        "not_operator": _visit_clean,
        "binary_operator": _visit_operator,
        "binary_expression": _visit_operator,
        "unary_expression": _visit_not,
        "string": _visit_text,
        "template_string": _visit_text,
        "keyword_argument": _visit_keyword,
        "subscript": _visit_subscript,
        "subscript_expression": _visit_subscript,
        "conditional_expression": _visit_conditional,
        "ternary_expression": _visit_conditional,
        "as_pattern": _visit_as_pattern,
        "if_statement": _visit_if,
        "try_statement": _visit_try,
        "return_statement": _visit_exit,
        "raise_statement": _visit_exit,
        "throw_statement": _visit_exit,
        "break_statement": _visit_jump,
        "continue_statement": _visit_jump,
        "expression_statement": _visit_expression_statement,
    }

    # --- Sources and sinks -------------------------------------------------------------------

    def _is_source(self, name: str) -> bool:
        return self._source_pattern is not None and bool(
            self._source_pattern.search(name)
            or self._source_pattern.search(full_name(name, self._aliases))
        )

    def _new_source(self, node: Node) -> _Taint:
        return _Taint(_line(node), f"Untrusted input: {_label(node)}")

    def _add_parameters(self, function: Node, decorators: list[str]) -> None:
        routes = " ".join(text for text in decorators if ROUTE_DECORATOR.match(text))
        if not routes and not self._spec.parameters_are_sources:
            return
        converted = set(CONVERTED_IN_ROUTE.findall(routes))
        for name, node in _parameters(function):
            if name in {"self", "cls", "request"} or name in converted:
                continue
            if routes:
                text = f"Untrusted input: `{name}`, which comes from the web request"
                self._state[name] = _Taint(_line(node), text)
            else:
                text = f"Function parameter `{name}`, which may hold untrusted input"
                self._state[name] = _Taint(_line(node), text, from_parameter=True, certain=False)

    def _check_sink(
        self,
        call: Node,
        name: str,
        function: Node,
        receiver: _Taint | None,
        arguments: list[tuple[int | str, Node, _Taint | None]],
    ) -> None:
        sink = find_match(name, self._spec.sinks)
        if sink is None:
            return
        dangerous = self._spec.sinks[sink]
        taints = [
            taint for key, _, taint in arguments if dangerous == ANY_ARGUMENT or key in dangerous
        ]
        if RECEIVER in dangerous:
            taints.append(receiver)
        taint = _strongest(taints)
        if taint is not None:
            self._add_flow(call, taint, f"{node_text(function)}()")

    def _add_flow(self, sink: Node, taint: _Taint, label: str) -> None:
        # The text of the sink ends in the interesting part, so shorten it at the start.
        label = " ".join(label.split())
        if len(label) > MAX_LABEL_LENGTH:
            label = "..." + label[-MAX_LABEL_LENGTH:]
        flow = TaintFlow(
            sink=sink,
            trace=[
                *taint.trace(),
                TraceStep(line=_line(sink), description=f"Reaches {label}"),
            ],
            confidence=Confidence.HIGH if taint.certain else Confidence.MEDIUM,
            from_parameter=taint.from_parameter,
            in_text=taint.in_text,
        )
        # A loop body is read twice. Keep the stronger flow.
        known = self._flows.get(sink.id)
        if known is None or (known.confidence, flow.confidence) == (
            Confidence.MEDIUM,
            Confidence.HIGH,
        ):
            self._flows[sink.id] = flow

    # --- Variables ---------------------------------------------------------------------------

    def _read_name(self, node: Node, name: str | None = None) -> _Taint | None:
        """`user.name` is tainted if `user.name` or `user` is tainted."""
        name = name or node_text(node)
        if self._is_source(name):
            return self._new_source(node)
        known = (self._state[part] for part in _name_and_objects(name) if part in self._state)
        return next(known, None)

    def _forget(self, name: str) -> None:
        for known in [k for k in self._state if k == name or k.startswith(f"{name}.")]:
            del self._state[known]

    def _trust(self, names: Iterable[str]) -> None:
        for name in names:
            self._forget(name)

    def _assign(self, target: Node, taint: _Taint | None) -> None:
        """Store the taint of a value in the variable or variables of `target`."""
        overwrites = True
        while True:
            if target.type in {"subscript", "subscript_expression", "pointer_expression"}:
                # `data["a"] = x` changes one part of `data`, so the rest stays as it was.
                overwrites = False
                inner = next(
                    filter(None, map(target.child_by_field_name, ("value", "object", "argument")))
                )
            elif target.type in {"pointer_declarator", "array_declarator"}:
                inner = target.child_by_field_name("declarator")
            elif target.type == "parenthesized_expression" and target.named_child_count:
                inner = target.named_children[0]
            else:
                break
            if inner is None:
                return
            target = inner

        if target.type in NAME_TYPES or target.type in MEMBER_FIELDS:
            names = [split_name(target)[0]]
        else:
            names = _names_in_pattern(target)
        for name in names:
            if name.startswith(UNKNOWN):
                continue
            if overwrites:
                self._forget(name)
            if taint is not None:
                self._state[name] = _stored(taint, _line(target), name)

    def _write_to_arguments(
        self,
        call: Node,
        name: str,
        function: Node,
        arguments: list[tuple[int | str, Node, _Taint | None]],
        tainted: _Taint | None,
    ) -> None:
        """Some functions change their arguments or their object instead of returning data."""
        for position in self._spec.filled_arguments.get(name, ()):
            if position < len(arguments):
                target = arguments[position][1]
                self._mark(target, self._new_source(call))
        if tainted is None:
            return
        if name in carriers.COPY_FUNCTIONS and arguments:
            is_text = name in {"sprintf", "snprintf", "strcat", "strncat"}
            self._mark(arguments[0][1], tainted.joined() if is_text else tainted)
        elif find_match(name, carriers.ADDING_METHODS) and function.type in MEMBER_FIELDS:
            object_field, _ = MEMBER_FIELDS[function.type]
            self._mark(function.child_by_field_name(object_field), tainted)

    def _mark(self, node: Node, taint: _Taint) -> None:
        """Taint an existing variable, such as `buffer`, `&number` or `buffer + 4`."""
        for part in walk(node):
            if part.type in NAME_TYPES or part.type in MEMBER_FIELDS:
                name, base = split_name(part)
                if base is None:
                    self._state[name] = _stored(taint, _line(node), name)
                return

    # --- Branches and checks -----------------------------------------------------------------

    def _merge(self, ends: list[_End]) -> None:
        """Continue after branches. A branch that returned no longer matters."""
        open_ends = [state for state, continues in ends if continues]
        self._continues = bool(open_ends)
        self._state = _merge_states(open_ends or [state for state, _ in ends])

    def _checked_names(self, condition: Node, depth: int = 0) -> tuple[set[str], set[str]]:
        """Return the variables that are safe if the condition is true, and if it is false."""
        nothing: tuple[set[str], set[str]] = set(), set()
        while condition.type == "parenthesized_expression" and condition.named_children:
            condition = condition.named_children[0]
        operator = node_text(condition.child_by_field_name("operator"))

        if depth > MAX_CONDITION_DEPTH:
            return nothing
        if condition.type == "not_operator" or operator == "!":
            argument = condition.child_by_field_name("argument")
            when_true, when_false = self._checked_names(argument, depth + 1)
            return when_false, when_true
        if operator in {"and", "or", "&&", "||"}:
            left = self._checked_names(condition.child_by_field_name("left"), depth + 1)
            right = self._checked_names(condition.child_by_field_name("right"), depth + 1)
            if operator in {"and", "&&"}:
                return left[0] | right[0], left[1] & right[1]
            return left[0] & right[0], left[1] | right[1]
        if condition.type in CALL_TYPES:
            return self._guarded_names(condition), set()
        if condition.type in {"comparison_operator", "binary_expression"}:
            return self._compared_names(condition)
        return nothing

    def _compared_names(self, comparison: Node) -> tuple[set[str], set[str]]:
        operands = comparison.named_children
        if len(operands) != 2:
            return set(), set()
        left, right = operands
        between = [child for child in comparison.children if child not in operands]
        operator = " ".join(" ".join(node_text(child) for child in between).split())
        names: set[str] = set()

        if operator in {"in", "not in"}:
            if right.type in MEMBER_FIELDS and self._guards(split_name(right)[0]):
                names = self._safe_operands([right])  # `BASE in path.parents`
            elif right.type not in STRING_TYPES and self._is_trusted(right):
                names = self._tainted_names(left)  # `name in ALLOWED`
        elif operator in {"==", "===", "!=", "!=="}:
            for one, other in ((left, right), (right, left)):
                if one.type in CONSTANT_TYPES and self._is_trusted(one):
                    if other.type in NAME_TYPES or other.type in MEMBER_FIELDS:
                        names |= self._tainted_names(other)  # `name == "start"`
                elif one.type in CALL_TYPES and self._is_trusted(other):
                    names |= self._guarded_names(one)  # `commonpath([BASE, path]) == BASE`
        is_negative = operator in {"not in", "!=", "!=="}
        return (set(), names) if is_negative else (names, set())

    def _guards(self, name: str) -> bool:
        return find_match(full_name(name, self._aliases), self._spec.guards) is not None

    def _guarded_names(self, call: Node) -> set[str]:
        """The variables that are safe when this call returns true."""
        function = call.child_by_field_name("function")
        if function is None:
            return set()
        name = split_name(function)[0]
        arguments = _argument_nodes(call)
        if self._guards(name):
            return self._safe_operands([function, *arguments])
        if find_match(name, carriers.SAFE_TEXT_CHECKS):
            return self._tainted_names(function)
        if find_match(name, carriers.MEMBERSHIP_METHODS) and self._is_trusted(function):
            return set().union(*map(self._tainted_names, arguments))
        return set()

    def _safe_operands(self, operands: list[Node]) -> set[str]:
        """The tainted variables in a guard, without those that skipped the normalizer."""
        safe = set()
        for operand in operands:
            normalized_here = any(
                find_match(self._call_name(node), self._spec.normalizers)
                for node in walk(operand)
                if node.type in CALL_TYPES
            )
            safe |= {
                name
                for name in self._tainted_names(operand)
                if not self._spec.normalizers or normalized_here or self._state[name].normalized
            }
        return safe

    def _call_name(self, call: Node) -> str:
        function = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        return full_name(split_name(function)[0], self._aliases)

    def _is_trusted(self, node: Node) -> bool:
        """An attacker cannot control this value: it uses no tainted variable and no source."""
        if self._tainted_names(node):
            return False
        for part in walk(node):
            if part.type in CALL_TYPES and self._call_name(part) in self._source_functions:
                return False
            if part.type in NAME_TYPES and self._is_source(node_text(part)):
                return False
            if part.type in MEMBER_FIELDS and self._is_source(split_name(part)[0]):
                return False
        return True

    def _tainted_names(self, node: Node) -> set[str]:
        """The tainted variables that an expression uses."""
        names = set()
        parts = [node]
        while parts:
            part = parts.pop()
            if part.type in NAME_TYPES or part.type in MEMBER_FIELDS:
                name, base = split_name(part)
                names |= {known for known in _name_and_objects(name) if known in self._state}
                if base is not None:
                    parts.append(base)
            else:
                parts.extend(part.children)
        return names


# --- Helpers without state --------------------------------------------------------------------


def _name_and_objects(name: str) -> list[str]:
    """`user.address.city` gives itself, `user.address` and `user`."""
    parts = name.split(".")[:MAX_NAME_PARTS]
    return [".".join(parts[:length]) for length in range(len(parts), 0, -1)]


def _merge_states(states: list[_State]) -> _State:
    merged: _State = {}
    for state in states:
        for name, taint in state.items():
            known = merged.get(name)
            if known is None or taint.strength > known.strength:
                merged[name] = taint
    return merged


def _stored(taint: _Taint, line: int, name: str) -> _Taint:
    if taint.joined_now:
        return taint.step(line, f"Joined into the text in `{name}`")
    if taint.line == line:
        return taint  # `name = request.args["name"]` needs only one step
    return taint.step(line, f"Stored in `{name}`")


def _line(node: Node) -> int:
    return node.start_point.row + 1


def _label(node: Node) -> str:
    text = " ".join(node_text(node).split())
    return text if len(text) <= MAX_LABEL_LENGTH else text[:MAX_LABEL_LENGTH] + "..."


def _argument_nodes(call: Node) -> list[Node]:
    arguments = call.child_by_field_name("arguments")
    if arguments is None:
        return []
    if arguments.type not in {"argument_list", "arguments"}:
        return [arguments]  # `f(x for x in y)` in Python, f`text` in JavaScript
    return [child for child in arguments.named_children if child.type != "comment"]


def _converts_to_number(call: Node) -> bool:
    """`request.args.get("id", type=int)` in Flask."""
    return any(
        argument.type == "keyword_argument"
        and node_text(argument.child_by_field_name("name")) == "type"
        and node_text(argument.child_by_field_name("value")) in carriers.CLEANERS
        for argument in _argument_nodes(call)
    )


def _names_in_pattern(pattern: Node) -> list[str]:
    """The variables in `a, (b, *c)` or `{a, b: c = 1}`."""
    return [
        node_text(node)
        for node in walk(pattern)
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}
    ]


def _parameters(function: Node) -> list[tuple[str, Node]]:
    """The names of the parameters, without those that cannot hold text."""
    holder = function.child_by_field_name("parameters") or function.child_by_field_name("parameter")
    declarator = function.child_by_field_name("declarator")  # C
    while holder is None and declarator is not None:
        holder = declarator.child_by_field_name("parameters")
        declarator = declarator.child_by_field_name("declarator")
    if holder is None:
        return []

    found = []
    for parameter in [holder] if holder.type in NAME_TYPES else holder.named_children:
        annotation = node_text(parameter.child_by_field_name("type"))
        default = node_text(parameter.child_by_field_name("value"))
        if SAFE_ANNOTATION.fullmatch(annotation) or default.startswith("Depends("):
            continue
        target = (
            parameter.child_by_field_name("name")
            or parameter.child_by_field_name("declarator")
            or parameter.child_by_field_name("left")
            or parameter
        )
        if target.type == "typed_parameter":
            target = target.named_children[0]
        found.extend((name, parameter) for name in _names_in_pattern(target))
    return found
