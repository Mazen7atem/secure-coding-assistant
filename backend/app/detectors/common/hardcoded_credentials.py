"""Detect nonempty literal credentials assigned to credential-like names (CWE-798)."""

import re

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.engine.nodes import make_finding, node_text, walk

NAMES = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "apisecret",
    "accesstoken",
    "authtoken",
    "clientsecret",
    "privatekey",
    "dbpassword",
    "secretkey",
    "refreshtoken",
}


def credential_name(node: Node | None) -> bool:
    if node is None:
        return False
    for field in ("property", "attribute", "declarator"):
        child = node.child_by_field_name(field)
        if child is not None:
            return credential_name(child)
    name = re.sub(r"[^a-z0-9]", "", node_text(node).lower())
    return name in NAMES


def literal(node: Node | None) -> bool:
    if node is None or node.type not in {"string", "string_literal", "preproc_arg"}:
        return False
    if any(child.type in {"interpolation", "template_substitution"} for child in walk(node)):
        return False
    return bool(re.fullmatch(r"""(?:[rRuUbB]*)(["'])(.+)\1""", node_text(node), re.DOTALL))


FIELDS = {
    "assignment": ("left", "right"),
    "assignment_expression": ("left", "right"),
    "variable_declarator": ("name", "value"),
    "init_declarator": ("declarator", "value"),
    "pair": ("key", "value"),
    "preproc_def": ("name", "value"),
}


class HardcodedCredentialsDetector(Detector):
    rule_id = "hardcoded-credentials"
    languages = frozenset({Language.PYTHON, Language.JAVASCRIPT, Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        findings = []
        for node in walk(source_file.tree.root_node):
            fields = FIELDS.get(node.type)
            if fields is None:
                continue
            name, value = (node.child_by_field_name(field) for field in fields)
            if credential_name(name) and literal(value):
                findings.append(
                    make_finding(
                        rule_id=self.rule_id,
                        source_file=source_file,
                        node=node,
                        confidence=Confidence.MEDIUM,
                    )
                )
        return findings
