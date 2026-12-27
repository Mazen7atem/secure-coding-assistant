"""Finds numbers from outside that are used as an index or a size without a check (CWE-20).

We read a function from top to bottom and remember the numbers that come from a function such
as `atoi`. For each number we also remember which limits the code has checked. A number is safe
when it has a lower and an upper limit. This is a rule of thumb, not a proof of memory safety:
we do not know the real size of the array.
"""

import re
from collections.abc import Iterator
from typing import NamedTuple

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding, TraceStep
from app.engine.nodes import make_finding, node_text, walk

CONVERSIONS = {"atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull"}
# Function name -> positions of the arguments that are a size.
SIZE_ARGUMENTS = {
    "malloc": (0,),
    "calloc": (0, 1),
    "realloc": (1,),
    "memcpy": (2,),
    "memmove": (2,),
    "memset": (2,),
    "read": (2,),
}
# The code after a call of these functions does not run.
EXIT_FUNCTIONS = {"exit", "_exit", "_Exit", "quick_exit", "abort", "err", "errx"}
UNSIGNED_TYPE = re.compile(r"\b(unsigned|size_t|uint\d+_t|uintptr_t)\b")

# `i < 10` is wrong when `i >= 10` is true, and `10 > i` means the same as `i < 10`.
OPPOSITE = {"<": ">=", ">=": "<", ">": "<=", "<=": ">", "==": "!=", "!=": "=="}
MIRRORED = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}

LOW, HIGH = "low", "high"

# Real functions have a few numbers from outside. A hostile file with many thousands would keep
# the scanner busy for minutes. The scanner lists the error, so the user sees what was skipped.
MAX_NUMBERS = 1000


class Number(NamedTuple):
    """A number from outside: where it was converted, and which limits are checked."""

    source: Node
    limits: frozenset[str] = frozenset()

    @property
    def is_checked(self) -> bool:
        return self.limits == {LOW, HIGH}


# The numbers that we know at one place in the code. None means that this place is never
# reached, for example after `return`.
State = dict[str, Number] | None


def merge(states: list[State]) -> State:
    """Join the paths that meet at one place. A limit counts only if every path checked it."""
    reached = [state for state in states if state is not None]
    if not reached:
        return None
    others = [state for state in reached if state is not reached[0]]
    if not others:
        return reached[0]  # no path changed anything
    merged = dict(reached[0])
    for state in others:
        for name, number in state.items():
            if name in merged:
                number = Number(number.source, number.limits & merged[name].limits)
            merged[name] = number
    return merged


def without_brackets(node: Node | None) -> Node | None:
    """Turn `(i)` and `(size_t)i` into `i`."""
    while node is not None and node.type in {"parenthesized_expression", "cast_expression"}:
        value = node.child_by_field_name("value")
        node = value or next(iter(node.named_children), None)
    return node


def variable_name(node: Node | None) -> str | None:
    """Return the variable that holds the value of `i`, `(i)` or `(i = atoi(text))`."""
    node = without_brackets(node)
    if node is not None and node.type == "assignment_expression":
        node = without_brackets(node.child_by_field_name("left"))
    return node_text(node) if node is not None and node.type == "identifier" else None


def fixed_number(node: Node | None) -> int | None:
    text = node_text(without_brackets(node)).replace(" ", "").rstrip("uUlL")
    try:
        return int(text, 0)
    except ValueError:
        return None


def operands(condition: Node | None, operator: str) -> list[Node]:
    """Split `a || b || c` into its parts. Returns [condition] if it has another operator."""
    parts, stack = [], [condition]
    while stack:
        node = without_brackets(stack.pop())
        if node is None:
            continue
        if operator_of(node) == operator:
            stack += [node.child_by_field_name("right"), node.child_by_field_name("left")]
        else:
            parts.append(node)
    return parts


def operator_of(node: Node) -> str:
    if node.type not in {"binary_expression", "unary_expression", "assignment_expression"}:
        return ""
    return node_text(node.child_by_field_name("operator"))


def arguments_of(call: Node) -> list[Node]:
    arguments = call.child_by_field_name("arguments")
    children = arguments.named_children if arguments else []
    return [child for child in children if child.type != "comment"]


class _NumberTracker:
    """Reads one function and collects the places where an unchecked number is used.

    The `_visit_...` methods do not call each other. `yield node` means "visit this node now",
    and `run` keeps the open visits in a list. So deeply nested code cannot reach Python's
    limit for nested calls. The taint tracker works in the same way.
    """

    def __init__(self) -> None:
        self.numbers: State = {}
        self.uses: list[tuple[Node, Node]] = []  # (place of the conversion, place of the use)
        self._unsigned: set[str] = set()
        self._breaks: list[State] = []  # the states at each `break` of the current loop
        self._gotos: dict[str, list[State]] = {}
        self._switch_start: State = None

    def run(self, body: Node) -> None:
        visits = [self._visit(body)]
        while visits:
            try:
                child = next(visits[-1])
            except StopIteration:
                visits.pop()
            else:
                if child is not None:
                    visits.append(self._visit(child))

    def _visit(self, node: Node) -> Iterator[Node | None]:
        return self.HANDLERS.get(node.type, _NumberTracker._visit_children)(self, node)

    def _visit_children(self, node: Node) -> Iterator[Node | None]:
        yield from node.named_children

    def _skip(self, node: Node) -> Iterator[Node | None]:
        yield None

    # --- What we know about numbers ---

    def _number(self, value: Node | None) -> Number | None:
        """Return the number from outside that this expression holds, if there is one."""
        name = variable_name(value)
        if name is not None:
            return (self.numbers or {}).get(name)
        value = without_brackets(value)
        if value is None or value.type != "call_expression":
            return None
        arguments = arguments_of(value)
        if node_text(value.child_by_field_name("function")) not in CONVERSIONS or not arguments:
            return None
        if arguments[0].type in {"string_literal", "concatenated_string"}:
            return None
        return Number(value)

    def _set(self, name: str, value: Node | None) -> None:
        if self.numbers is None:
            return
        number = self._number(value)
        if number is None and name not in self.numbers:
            return
        self.numbers = dict(self.numbers)  # another path may still use the old one
        self.numbers.pop(name, None)
        if number is not None:
            limits = number.limits | ({LOW} if name in self._unsigned else set())
            self.numbers[name] = Number(number.source, limits)
        if len(self.numbers) > MAX_NUMBERS:
            raise ValueError(f"more than {MAX_NUMBERS} numbers from outside in one function")

    def _use(self, value: Node | None, place: Node) -> bool:
        number = self._number(value)
        if self.numbers is None or number is None or number.is_checked:
            return False
        self.uses.append((number.source, place))
        return True

    # --- Checks ---

    def _assume(self, condition: Node | None, is_true: bool) -> None:
        """Remember the limits that hold when the condition is true (or false).

        `i >= 0 && i < 10` gives both limits when it is true. `i < 0 || i >= 10` gives both
        when it is false, because then each part is false.
        """
        if not self.numbers:
            return
        stack = [(condition, is_true)]
        while stack:
            node, truth = stack.pop()
            node = without_brackets(node)
            operator = operator_of(node) if node is not None else ""
            if operator == "!":
                stack.append((node.child_by_field_name("argument"), not truth))
            elif operator == ("&&" if truth else "||"):
                stack += [(part, truth) for part in operands(node, operator)]
            elif operator in OPPOSITE:
                operator = operator if truth else OPPOSITE[operator]
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                self._compare(left, operator, right)
                self._compare(right, MIRRORED[operator], left)

    def _compare(self, left: Node | None, operator: str, right: Node | None) -> None:
        name = variable_name(left)
        if name is None or name not in self.numbers:
            return
        limits = set()
        value = fixed_number(right)
        if operator in {"<", "<="}:
            other = self._number(right)
            if other is None or other.is_checked:  # `i < n` does not help if n is unchecked
                limits.add(HIGH)
        elif value is not None and operator == "==":
            limits = {LOW, HIGH}
        elif value is not None and value >= {">=": 0, ">": -1}.get(operator, value + 1):
            limits.add(LOW)
        if limits:
            number = self.numbers[name]
            self.numbers = self.numbers | {name: Number(number.source, number.limits | limits)}

    # --- Statements that split the path ---

    def _visit_if(self, node: Node) -> Iterator[Node | None]:
        """Also used for `condition ? a : b`, which has the same three parts."""
        condition = node.child_by_field_name("condition")
        yield condition
        start = self.numbers
        self._assume(condition, True)
        yield node.child_by_field_name("consequence")
        after_yes = self.numbers
        self.numbers = start
        self._assume(condition, False)
        yield node.child_by_field_name("alternative")
        self.numbers = merge([after_yes, self.numbers])

    def _visit_binary(self, node: Node) -> Iterator[Node | None]:
        """In `a && b`, the part b runs only if a is true. In `a || b`, only if a is false."""
        operator = operator_of(node)
        if operator not in {"&&", "||"}:
            yield from node.named_children
            return
        ends = []
        for part in operands(node, operator):
            yield part
            start = self.numbers
            self._assume(part, operator == "||")
            ends.append(self.numbers)
            self.numbers = start
            self._assume(part, operator == "&&")
        self.numbers = merge([*ends, self.numbers])

    def _visit_loop(self, node: Node) -> Iterator[Node | None]:
        outer_breaks, self._breaks = self._breaks, []
        condition = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")
        yield node.child_by_field_name("initializer")
        if node.type == "do_statement":
            yield body
            yield condition
            before = None
        else:
            yield condition
            before = self.numbers
            self._assume(condition, True)
            yield body
            yield node.child_by_field_name("update")
        self.numbers = merge([before, self.numbers])
        self._assume(condition, False)
        if condition is None or fixed_number(condition):  # `while (1)` ends only with `break`
            self.numbers = None
        self.numbers = merge([self.numbers, *self._breaks])
        self._breaks = outer_breaks

    def _visit_switch(self, node: Node) -> Iterator[Node | None]:
        outer = self._breaks, self._switch_start
        yield node.child_by_field_name("condition")
        self._breaks, self._switch_start = [], self.numbers
        self.numbers = None  # nothing runs before the first `case`
        yield node.child_by_field_name("body")
        self.numbers = merge([self._switch_start, self.numbers, *self._breaks])
        self._breaks, self._switch_start = outer

    def _visit_case(self, node: Node) -> Iterator[Node | None]:
        self.numbers = merge([self._switch_start, self.numbers])
        yield from node.named_children

    def _visit_preprocessor(self, node: Node) -> Iterator[Node | None]:
        """We do not know if `#ifdef` is true, so every part may run or not."""
        start = self.numbers
        alternative = node.child_by_field_name("alternative")
        for child in node.named_children:
            if child != alternative:
                yield child
        end = self.numbers
        self.numbers = start
        yield alternative
        self.numbers = merge([start, end, self.numbers])

    # --- Statements that leave the path ---

    def _visit_return(self, node: Node) -> Iterator[Node | None]:
        yield from node.named_children
        self.numbers = None

    def _visit_break(self, node: Node) -> Iterator[Node | None]:
        self._breaks.append(self.numbers)
        self.numbers = None
        yield None

    def _visit_goto(self, node: Node) -> Iterator[Node | None]:
        label = node_text(node.child_by_field_name("label"))
        self._gotos.setdefault(label, []).append(self.numbers)
        self.numbers = None
        yield None

    def _visit_label(self, node: Node) -> Iterator[Node | None]:
        label = node_text(node.child_by_field_name("label"))
        self.numbers = merge([self.numbers, *self._gotos.get(label, [])])
        yield from node.named_children

    # --- Values ---

    def _visit_declaration(self, node: Node) -> Iterator[Node | None]:
        if UNSIGNED_TYPE.search(node_text(node.child_by_field_name("type"))):
            for child in node.children_by_field_name("declarator"):
                self._unsigned.add(node_text(child.child_by_field_name("declarator") or child))
        yield from node.named_children

    def _visit_new_variable(self, node: Node) -> Iterator[Node | None]:
        value = node.child_by_field_name("value")
        yield value
        name = variable_name(node.child_by_field_name("declarator"))
        if name is not None:
            self._set(name, value)

    def _visit_assignment(self, node: Node) -> Iterator[Node | None]:
        target, value = node.child_by_field_name("left"), node.child_by_field_name("right")
        yield value
        name = variable_name(target)
        if name is None:
            yield target
        elif operator_of(node) in {"=", "%=", "&="}:
            self._set(name, value)

    def _visit_index(self, node: Node) -> Iterator[Node | None]:
        yield from node.named_children
        self._use(node.child_by_field_name("index"), node)

    def _visit_call(self, node: Node) -> Iterator[Node | None]:
        yield from node.named_children
        function = node_text(node.child_by_field_name("function"))
        arguments = arguments_of(node)
        for position in SIZE_ARGUMENTS.get(function, ()):
            if position < len(arguments) and self._use(arguments[position], node):
                break
        if function in EXIT_FUNCTIONS:
            self.numbers = None

    HANDLERS = {
        "if_statement": _visit_if,
        "conditional_expression": _visit_if,
        "binary_expression": _visit_binary,
        "while_statement": _visit_loop,
        "for_statement": _visit_loop,
        "do_statement": _visit_loop,
        "switch_statement": _visit_switch,
        "case_statement": _visit_case,
        "preproc_if": _visit_preprocessor,
        "preproc_ifdef": _visit_preprocessor,
        "preproc_elif": _visit_preprocessor,
        "preproc_elifdef": _visit_preprocessor,
        "return_statement": _visit_return,
        "continue_statement": _visit_return,
        "break_statement": _visit_break,
        "goto_statement": _visit_goto,
        "labeled_statement": _visit_label,
        "declaration": _visit_declaration,
        "init_declarator": _visit_new_variable,
        "assignment_expression": _visit_assignment,
        "subscript_expression": _visit_index,
        "call_expression": _visit_call,
        "sizeof_expression": _skip,  # the code inside `sizeof` does not run
        "function_definition": _skip,  # `detect` starts a new tracker for each function
    }


class ImproperInputValidationDetector(Detector):
    rule_id = "improper-input-validation"
    languages = frozenset({Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        findings = []
        for node in walk(source_file.tree.root_node):
            body = node.child_by_field_name("body") if node.type == "function_definition" else None
            if body is None:
                continue
            tracker = _NumberTracker()
            tracker.run(body)
            for source, place in sorted(tracker.uses, key=lambda use: use[1].start_byte):
                findings.append(
                    make_finding(
                        rule_id=self.rule_id,
                        source_file=source_file,
                        node=place,
                        confidence=Confidence.MEDIUM,
                        trace=[
                            TraceStep(
                                line=source.start_point.row + 1,
                                description="Number converted from a nonliteral input",
                            ),
                            TraceStep(
                                line=place.start_point.row + 1,
                                description="Number used as an index or size without a check",
                            ),
                        ],
                    )
                )
        return findings
