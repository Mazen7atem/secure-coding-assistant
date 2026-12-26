"""Finds the values that a JavaScript variable can have at one place in the code.

A variable belongs to one function, and only the assignments that can happen before a place
matter there. Shared by the JavaScript detectors. Owner: Member 2.
"""

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from tree_sitter import Node

from app.engine.nodes import node_text

FUNCTION_TYPES = frozenset(
    {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "generator_function",
        "generator_function_declaration",
    }
)
LOOP_TYPES = frozenset({"for_statement", "for_in_statement", "while_statement", "do_statement"})
# `let` and `const` are only visible inside one of these.
BLOCK_TYPES = frozenset({"statement_block", "switch_body", "for_statement", "for_in_statement"})
OPTIONAL_TYPES = frozenset({"else_clause", "switch_case", "switch_default", "catch_clause"})
PATTERN_NAMES = frozenset({"identifier", "shorthand_property_identifier_pattern"})


def _contains(outer: Node, inner: Node) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


@dataclass(frozen=True)
class _Place:
    """Where a piece of code is."""

    function: "_Function"
    block: Node
    branch: Node  # the smallest part around it that can be skipped, such as the body of an `if`
    loops: tuple[Node, ...] = ()
    allowlist_fallback: tuple[str, Node] | None = None


@dataclass(frozen=True)
class _Assignment:
    value: Node | None  # None if we do not know the value, for example of a parameter
    end: int
    visible_in: Node
    branch: Node
    loops: tuple[Node, ...]
    replaces: bool  # False for `text += value`, which keeps the old value


@dataclass
class _Function:
    node: Node
    parent: "_Function | None" = None
    children: list["_Function"] = field(default_factory=list)
    assignments: dict[str, list[_Assignment]] = field(default_factory=lambda: defaultdict(list))


class Assignments:
    """All assignments of a file. Built once, and then asked for each variable."""

    def __init__(self, root: Node, is_untrusted) -> None:
        self._is_untrusted = is_untrusted
        self._program = _Function(root)
        self._collect(root)

    def values_of(self, variable: Node) -> list[Node | None]:
        """Return the values that this variable can have here.

        None in the list means a value that we do not know. An empty list means that the
        variable is never assigned, so we know nothing about it.
        """
        name = node_text(variable)
        function: _Function | None = self._function_around(variable)
        place = variable
        while function is not None:
            is_outer = place is not variable
            found = self._values_at(function.assignments.get(name, []), place, is_outer)
            if found:
                return found
            # Look in the function around this one, at the place where this one is written.
            place, function = function.node, function.parent
        return []

    @staticmethod
    def _values_at(
        assignments: list[_Assignment], place: Node, is_outer: bool
    ) -> list[Node | None]:
        before: list[Node | None] = []
        later: list[Node | None] = []
        for assignment in assignments:
            if not _contains(assignment.visible_in, place):
                continue
            if assignment.end <= place.start_byte:
                if assignment.replaces and _contains(assignment.branch, place):
                    before = []
                before.append(assignment.value)
            elif is_outer or any(_contains(loop, place) for loop in assignment.loops):
                # A callback can run after this assignment, or the loop comes back to `place`.
                if assignment.replaces and _contains(assignment.branch, place):
                    later = []
                later.append(assignment.value)
        return before + later

    def _function_around(self, node: Node) -> _Function:
        function = self._program
        while True:
            children = function.children  # in the order of the source code
            index = bisect_right(children, node.start_byte, key=lambda f: f.node.start_byte) - 1
            if index < 0 or not _contains(children[index].node, node):
                return function
            function = children[index]

    def _collect(self, root: Node) -> None:
        waiting = [(root, _Place(self._program, root, root))]
        while waiting:
            node, place = waiting.pop()
            if node.type in FUNCTION_TYPES:
                function = _Function(node, place.function)
                place.function.children.append(function)
                place = _Place(function, node, node)
                self._add_parameters(node, place)
            else:
                self._add_assignment(node, place)
            waiting.extend(reversed(list(self._children(node, place))))

    @staticmethod
    def _children(node: Node, place: _Place) -> Iterator[tuple[Node, _Place]]:
        if node.type in BLOCK_TYPES:
            place = replace(place, block=node)
        if node.type in LOOP_TYPES:
            place = replace(place, loops=(*place.loops, node))
        skippable = []
        if node.type in LOOP_TYPES:
            skippable = [node.child_by_field_name("body")]
        elif node.type == "if_statement":
            skippable = [node.child_by_field_name("consequence")]
        for child in node.named_children:
            if child in skippable or child.type in OPTIONAL_TYPES:
                fallback = None
                if node.type == "if_statement" and child in skippable:
                    name = _allowlist_name(node.child_by_field_name("condition"))
                    fallback = (name, place.branch) if name else None
                yield child, replace(place, branch=child, allowlist_fallback=fallback)
            else:
                yield child, place

    def _add_parameters(self, function: Node, place: _Place) -> None:
        holder = function.child_by_field_name("parameters") or function.child_by_field_name(
            "parameter"
        )
        if holder is not None:
            for name in _names_in(holder):
                self._add(node_text(name), None, name.end_byte, function, place)

    def _add_assignment(self, node: Node, place: _Place) -> None:
        if node.type == "variable_declarator":
            target = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
        elif node.type in {"assignment_expression", "augmented_assignment_expression"}:
            target = node.child_by_field_name("left")
            value = node.child_by_field_name("right")
        elif node.type == "for_in_statement":
            target = node.child_by_field_name("left")
            value = node.child_by_field_name("right")
        else:
            return
        if target is None or value is None:
            return

        visible_in = place.function.node
        if node.type == "for_in_statement":
            visible_in = node
        elif node.parent is not None and node.parent.type == "lexical_declaration":
            visible_in = place.block
        end = value.end_byte if node.type == "for_in_statement" else node.end_byte

        if target.type == "identifier" and node.type != "for_in_statement":
            replaces = node.type != "augmented_assignment_expression"
            self._add(node_text(target), value, end, visible_in, place, replaces)
        elif target.type in {"identifier", "object_pattern", "array_pattern"}:
            # `const { next } = req.query`: each variable is a part of the value.
            part = value if self._is_untrusted(value) else None
            for name in _names_in(target):
                self._add(node_text(name), part, end, visible_in, place)

    @staticmethod
    def _add(
        name: str,
        value: Node | None,
        end: int,
        visible_in: Node,
        place: _Place,
        replaces: bool = True,
    ) -> None:
        branch = place.branch
        if place.allowlist_fallback and place.allowlist_fallback[0] == name:
            # `if (!ALLOWED.includes(url)) url = "/home"`: after it, `url` is always safe.
            branch = place.allowlist_fallback[1]
        place.function.assignments[name].append(
            _Assignment(value, end, visible_in, branch, place.loops, replaces)
        )


def _names_in(pattern: Node) -> list[Node]:
    """The new variables in `{ a, b: c = d }`, which are `a` and `c`."""
    names = []
    waiting = [pattern]
    while waiting:
        node = waiting.pop()
        if node.type in PATTERN_NAMES:
            names.append(node)
        elif node.type in {"assignment_pattern", "object_assignment_pattern"}:
            waiting.append(node.child_by_field_name("left"))
        elif node.type == "pair_pattern":
            waiting.append(node.child_by_field_name("value"))
        else:
            waiting.extend(node.named_children)
    return names


def _allowlist_name(condition: Node | None) -> str | None:
    """Return `url` for the condition `(!ALLOWED.includes(url))`."""
    while condition is not None and condition.type == "parenthesized_expression":
        condition = condition.named_children[0] if condition.named_children else None
    if condition is None or condition.type != "unary_expression":
        return None
    check = condition.child_by_field_name("argument")
    if node_text(condition.child_by_field_name("operator")) != "!" or check is None:
        return None
    function = check.child_by_field_name("function")
    arguments = check.child_by_field_name("arguments")
    if function is None or arguments is None or arguments.named_child_count != 1:
        return None
    method = node_text(function.child_by_field_name("property"))
    list_name = node_text(function.child_by_field_name("object"))
    argument = arguments.named_children[0]
    if method in {"includes", "has"} and argument.type == "identifier":
        return node_text(argument) if list_name != node_text(argument) else None
    return None
