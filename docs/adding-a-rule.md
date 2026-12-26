# Adding a rule

This guide builds a small example rule from start to end. The rule is **not** one of our 12, so do not
add it to the project. It finds Python web apps that are started in debug mode: `app.run(debug=True)`.

Our 12 rules already have a YAML file and a detector file with TODOs. For those, fill in the existing
files.

## 1. Write the rule text

The file name is the rule id: `backend/app/rules/debug-mode-enabled.yaml`.

```yaml
id: debug-mode-enabled
name: Debug mode enabled
cwe: CWE-489
owasp: "A02:2025 Security Misconfiguration"
severity: medium
explanation: >-
  The web app is started with debug mode on. Debug mode shows internal details when an error happens.
danger: >-
  A visitor who causes an error can see source code and settings. In Flask, the debugger can also let
  them run code on the server.
recommendation: >-
  Leave debug mode off by default. Turn it on only on your own computer.
examples:
  python:
    vulnerable: |
      app.run(debug=True)
    fixed: |
      app.run()
```

- Find the CWE on [cwe.mitre.org](https://cwe.mitre.org) and the category on the official
  [OWASP Top 10:2025](https://owasp.org/Top10/2025/) pages. If no category lists the CWE, write
  `owasp: null`. Do not guess.
- `explanation` says what is wrong, `danger` says what an attacker can do, and `recommendation` says what
  to do instead.
- Write one example for each language that the detector supports.

## 2. Look at the syntax tree

Save this as a temporary file outside the repository, run it, and read the node names:

```python
import tree_sitter_python
from tree_sitter import Language, Parser

parser = Parser(Language(tree_sitter_python.language()))
print(parser.parse(b"app.run(debug=True)").root_node)
```

For the other languages, use `tree_sitter_javascript` or `tree_sitter_c`.

## 3. Write the detector

`backend/app/detectors/python/debug_mode_enabled.py`:

```python
"""Debug mode enabled (CWE-489)."""

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.engine.nodes import make_finding, node_text, walk


def turns_on_debug(call: Node) -> bool:
    function = call.child_by_field_name("function")
    arguments = call.child_by_field_name("arguments")
    return (
        node_text(function).endswith(".run")
        and arguments.type == "argument_list"
        and any(node_text(argument) == "debug=True" for argument in arguments.named_children)
    )


class DebugModeEnabledDetector(Detector):
    rule_id = "debug-mode-enabled"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        return [
            make_finding(
                rule_id=self.rule_id,
                source_file=source_file,
                node=node,
                confidence=Confidence.HIGH,
            )
            for node in walk(source_file.tree.root_node)
            if node.type == "call" and turns_on_debug(node)
        ]
```

tree-sitter counts lines and columns from 0, and columns in bytes. Our models count from 1, and columns in
characters. `make_finding` converts both. Use `walk` to visit the nodes: a recursive function would stop
with an error on deeply nested code.

The scanner finds the class by itself. You do not have to register it anywhere.

This rule needs no data flow, so `trace` stays empty.

### Following untrusted data

For a rule that follows data, describe the sources, sinks and sanitizers, and let `engine/taint.py` find the
paths. It works for Python, JavaScript and C. This example is for C:

```python
from app.engine.taint import TaintSpec, find_flows

SPEC = TaintSpec(
    sources=frozenset({"argv", "getenv()"}),  # brackets: the result of a function
    sinks={"system": (0,), "popen": (0,)},  # which arguments are dangerous, counted from 0
    sanitizers=frozenset({"escape_shell"}),
    filled_arguments={"fgets": (0,), "gets": (0,)},  # functions that write input into an argument
)


def detect(self, source_file):
    return [
        make_finding(
            rule_id=self.rule_id,
            source_file=source_file,
            node=flow.sink,
            confidence=flow.confidence,
            trace=flow.trace,
        )
        for flow in find_flows(source_file, SPEC)
    ]
```

- `"*.execute"` means a method called `execute` on any object.
- In JavaScript, `"*.innerHTML": ANY_ARGUMENT` finds an assignment to that property.
- A check such as `if (!ALLOWED.includes(name)) return;` makes `name` clean after it.
- Only calls and property assignments can be sinks. An array index (`list[number]`) cannot, and a size check
  such as `if (number < 10)` is not understood.
- The other fields are explained in `TaintSpec`.

## 4. Add two samples

`samples/vulnerable/python/debug_mode_enabled.py`:

```python
from flask import Flask

app = Flask(__name__)
app.run(debug=True)  # VULNERABLE
```

`samples/fixed/python/debug_mode_enabled.py`:

```python
from flask import Flask

app = Flask(__name__)
app.run()
```

Add both to `evaluation/expected.yaml`:

```yaml
samples:
  - file: vulnerable/python/debug_mode_enabled.py
    findings:
      - rule_id: debug-mode-enabled
        line: 4
  - file: fixed/python/debug_mode_enabled.py
    findings: []
```

## 5. Test it

`tests/detectors/test_debug_mode_enabled.py`. The `make_source` fixture parses the text, so the test does
not need the engine.

```python
from app.contracts.models import Language
from app.detectors.python.debug_mode_enabled import DebugModeEnabledDetector
from app.paths import REPO_ROOT


def scan_sample(make_source, kind):
    path = REPO_ROOT / "samples" / kind / "python" / "debug_mode_enabled.py"
    source = make_source(path.read_text(encoding="utf-8"), Language.PYTHON)
    return DebugModeEnabledDetector().detect(source)


def test_vulnerable_sample_is_detected_at_the_right_line(make_source):
    assert [finding.line for finding in scan_sample(make_source, "vulnerable")] == [4]


def test_fixed_sample_is_clean(make_source):
    assert scan_sample(make_source, "fixed") == []
```

A completely new rule also needs an entry in `fixtures/sample_rules.json`. A test compares that file with
the rule files.

## 6. Finish

- Run `ruff check .`, `ruff format .` and `pytest`.
- Write down what the rule gets wrong in `docs/report/08-limitations.md`. This one misses
  `app.debug = True`, and it also reports a `.run(debug=True)` that has nothing to do with a web app.
- Open a pull request and go through its checklist.
