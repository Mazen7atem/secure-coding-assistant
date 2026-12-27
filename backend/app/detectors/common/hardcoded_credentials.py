"""Finds fixed texts that are stored under the name of a credential (CWE-798)."""

import re

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.engine.nodes import make_finding, node_text, walk

# The last word of the name, as in `password`, `ADMIN_PASSWORD` and `clientSecret`.
PASSWORD_WORDS = {"password", "passwd", "pwd", "dbpassword"}
SECRET_WORDS = {"secret", "apikey", "apisecret", "clientsecret", "privatekey", "secretkey"}
SECRET_WORDS |= {"accesstoken", "authtoken", "refreshtoken"}
# The last two words of the name, as in `api_key` and `AWS_SECRET_ACCESS_KEY`.
SECRET_PAIRS = {
    ("api", "key"),
    ("access", "key"),
    ("private", "key"),
    ("secret", "key"),
    ("access", "token"),
    ("auth", "token"),
    ("refresh", "token"),
    ("api", "token"),
}

# Node type -> fields with the name and the value.
FIELDS = {
    "assignment": ("left", "right"),
    "assignment_expression": ("left", "right"),
    "assignment_pattern": ("left", "right"),
    "variable_declarator": ("name", "value"),
    "init_declarator": ("declarator", "value"),
    "initializer_pair": ("designator", "value"),
    "field_definition": ("property", "value"),
    "keyword_argument": ("name", "value"),
    "default_parameter": ("name", "value"),
    "typed_default_parameter": ("name", "value"),
    "pair": ("key", "value"),
    "preproc_def": ("name", "value"),
}
# `user.password`, `config["password"]` and `*password`: the field that holds the name.
NAME_FIELDS = ("property", "attribute", "subscript", "index", "declarator")

NAME = re.compile(r"""["']?[\w$#.-]+["']?""")
WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
TEXT = re.compile(r"""[rRuUbB]*(["'`])(.+)\1""", re.DOTALL)
RANDOM_TEXT = re.compile(r"(?=.*[A-Za-z])(?=.*\d)[\w.+/=:-]{12,}")


def words_of(text: str) -> list[str]:
    """Split `ADMIN_PASSWORD` or `adminPassword` into ["admin", "password"]."""
    return [word.lower() for word in WORD.findall(text)]


def name_words(node: Node | None) -> list[str]:
    """Return the words of the variable, attribute or key that gets the value."""
    while node is not None:
        inner = (node.child_by_field_name(field) for field in NAME_FIELDS)
        child = next((child for child in inner if child is not None), None)
        if child is None:
            break
        node = child
    text = node_text(node).strip()
    return words_of(text) if NAME.fullmatch(text) else []


def fixed_text(node: Node | None) -> str | None:
    """Return the text of a string without variables in it, or None."""
    if node is None or node.type not in {
        "string",
        "string_literal",
        "template_string",
        "preproc_arg",
    }:
        return None
    if any(child.type in {"interpolation", "template_substitution"} for child in walk(node)):
        return None
    match = TEXT.fullmatch(node_text(node).strip())
    return match.group(2) if match else None


def is_credential(name: list[str], value: str) -> bool:
    if not name or not any(character.isalnum() for character in value):
        return False  # a mask such as "****"
    is_password = name[-1] in PASSWORD_WORDS
    if is_password or name[-1] in SECRET_WORDS or tuple(name[-2:]) in SECRET_PAIRS:
        if words_of(value) == name:
            return is_password and len(name) == 1  # `apiKey = "apiKey"` is only a label
        # `forgot_password = "Did you forget it?"` is a message.
        is_message = re.search(r"\s", value) and not value.startswith("-----BEGIN")
        return len(name) == 1 or not is_message
    # `token` often means a piece of text, as in `token: "string"`. The value must look random.
    return name[-1] == "token" and RANDOM_TEXT.fullmatch(value) is not None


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
            text = fixed_text(value)
            if text is not None and is_credential(name_words(name), text):
                findings.append(
                    make_finding(
                        rule_id=self.rule_id,
                        source_file=source_file,
                        node=node,
                        confidence=Confidence.MEDIUM,
                    )
                )
        return findings
