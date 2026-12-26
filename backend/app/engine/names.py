"""Reads names such as `request.args.get` from the syntax tree. Owner: Member 1."""

from collections.abc import Iterable

from tree_sitter import Node

from app.contracts.models import Language
from app.engine.nodes import node_text, walk

# Each language calls `object.name` differently: node type -> (object field, name field).
MEMBER_FIELDS = {
    "attribute": ("object", "attribute"),  # Python
    "member_expression": ("object", "property"),  # JavaScript
    "field_expression": ("argument", "field"),  # C
}
NAME_TYPES = frozenset({"identifier", "this", "super", "shorthand_property_identifier"})
UNKNOWN = "?"


def split_name(node: Node) -> tuple[str, Node | None]:
    """Return the dotted name of an expression, and the part that is not a name.

    `request.args.get` gives ("request.args.get", None). `connect().cursor` gives
    ("?.cursor", the node of `connect()`), because the result of a call has no name.
    """
    parts: list[str] = []
    while True:
        if node.type in MEMBER_FIELDS:
            object_field, name_field = MEMBER_FIELDS[node.type]
            parts.append(node_text(node.child_by_field_name(name_field)))
            node = node.child_by_field_name(object_field)
        elif node.type == "parenthesized_expression" and node.named_child_count == 1:
            node = node.named_children[0]
        else:
            break
    is_name = node.type in NAME_TYPES
    parts.append(node_text(node) if is_name else UNKNOWN)
    return ".".join(reversed(parts)), None if is_name else node


def import_aliases(root: Node, language: Language) -> dict[str, str]:
    """Map each imported Python name to its full name.

    `import subprocess as sp` gives {"sp": "subprocess"}, and `from os import system`
    gives {"system": "os.system"}. Other languages give an empty mapping.
    """
    aliases: dict[str, str] = {}
    if language is not Language.PYTHON:
        return aliases
    for node in walk(root):
        if node.type not in {"import_statement", "import_from_statement"}:
            continue
        module = node_text(node.child_by_field_name("module_name"))
        for item in node.children_by_field_name("name"):
            if item.type == "aliased_import":
                name = node_text(item.child_by_field_name("name"))
                alias = node_text(item.child_by_field_name("alias"))
            else:
                name = node_text(item)
                # `import os.path` makes the name `os` available, not `os.path`.
                alias = name if module else name.split(".")[0]
                name = name if module else alias
            aliases[alias] = f"{module}.{name}" if module else name
    return aliases


def full_name(name: str, aliases: dict[str, str]) -> str:
    """Replace the first part of a name with what was imported under it."""
    first, dot, rest = name.partition(".")
    return f"{aliases.get(first, first)}{dot}{rest}"


def find_match(name: str, patterns: Iterable[str]) -> str | None:
    """Return the pattern that fits a function name, or None.

    A pattern is a full name ("os.system") or a method of any object ("*.execute").
    `patterns` must be a set or a dict, so that the lookup is fast.
    """
    if name in patterns:
        return name
    if "." in name:
        method = f"*.{name.rpartition('.')[2]}"
        if method in patterns:
            return method
    return None
