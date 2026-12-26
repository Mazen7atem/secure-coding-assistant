"""Tests for the four Python detectors and their samples (M1-5, M1-6)."""

import pytest

from app.contracts.models import Confidence, InputFile, Language
from app.detectors.python.insecure_deserialization import InsecureDeserializationDetector
from app.detectors.python.os_command_injection import OsCommandInjectionDetector
from app.detectors.python.path_traversal import PathTraversalDetector
from app.detectors.python.sql_injection import SqlInjectionDetector
from app.engine.registry import load_rules
from app.engine.scanner import scan
from app.paths import REPO_ROOT

DETECTORS = {
    "sql_injection": SqlInjectionDetector,
    "os_command_injection": OsCommandInjectionDetector,
    "path_traversal": PathTraversalDetector,
    "insecure_deserialization": InsecureDeserializationDetector,
}
IMPORTS = "import os, pickle, shlex, subprocess, yaml\nfrom flask import request\n"


@pytest.fixture
def check(make_source):
    """Scan the body of a function. Returns (line, confidence), where the body starts at line 1."""

    def run(detector, *statements, header="def view():"):
        code = IMPORTS + header + "\n" + "".join(f"    {line}\n" for line in statements)
        findings = detector().detect(make_source(code, Language.PYTHON))
        return [(finding.line - 3, finding.confidence.value) for finding in findings]

    return run


def read_sample(kind, name):
    return (REPO_ROOT / "samples" / kind / "python" / f"{name}.py").read_text(encoding="utf-8")


# --- Samples and rule text ---------------------------------------------------------------------


@pytest.mark.parametrize("name", DETECTORS)
def test_vulnerable_sample_is_detected_at_the_right_line(make_source, name):
    code = read_sample("vulnerable", name)
    [marked_line] = [n for n, line in enumerate(code.split("\n"), 1) if "VULNERABLE" in line]
    [finding] = DETECTORS[name]().detect(make_source(code, Language.PYTHON))

    assert finding.line == marked_line
    assert finding.rule_id == name.replace("_", "-")
    assert finding.confidence is Confidence.HIGH
    assert "request." in finding.trace[0].description
    assert finding.trace[-1].line == marked_line


@pytest.mark.parametrize("name", DETECTORS)
def test_fixed_sample_is_clean(make_source, name):
    code = read_sample("fixed", name)
    assert DETECTORS[name]().detect(make_source(code, Language.PYTHON)) == []


@pytest.mark.parametrize("name", DETECTORS)
def test_other_rules_do_not_report_the_samples(name):
    files = [
        InputFile(path=kind, language=Language.PYTHON, text=read_sample(kind, name))
        for kind in ("vulnerable", "fixed")
    ]
    findings = scan(files).findings
    assert [(f.file, f.rule_id) for f in findings] == [("vulnerable", name.replace("_", "-"))]


@pytest.mark.parametrize("name", DETECTORS)
def test_the_examples_in_the_rule_text_match_the_detector(make_source, name):
    rule = load_rules()[name.replace("_", "-")]
    example = rule.examples[Language.PYTHON]
    assert "TODO" not in rule.model_dump_json()

    imports = IMPORTS + "from pathlib import Path\n"
    detector = DETECTORS[name]()
    assert len(detector.detect(make_source(imports + example.vulnerable, Language.PYTHON))) == 1
    assert detector.detect(make_source(imports + example.fixed, Language.PYTHON)) == []


# --- SQL injection -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "query",
    [
        '"SELECT * FROM t WHERE a = \'" + name + "\'"',
        "f\"SELECT * FROM t WHERE a = '{name}'\"",
        "\"SELECT * FROM t WHERE a = '%s'\" % name",
        "\"SELECT * FROM t WHERE a = '{}'\".format(name)",
        "name",
    ],
)
def test_sql_text_with_untrusted_data(check, query):
    for call in (f"cursor.execute({query})", f"db.session.execute(text({query}))"):
        found = check(SqlInjectionDetector, 'name = request.args["n"]', call)
        assert [line for line, _ in found] == [2]


def test_sql_with_a_function_parameter(check):
    header = "def find(self, name, params=()):"
    query = "query = f\"SELECT * FROM t WHERE a = '{name}'\""
    found = check(SqlInjectionDetector, query, "self.db.execute(query)", header=header)
    assert found == [(2, "medium")]
    # A helper that only passes the query on is not the problem.
    assert check(SqlInjectionDetector, "self.db.execute(name, params)", header=header) == []


@pytest.mark.parametrize(
    "statement",
    [
        'cursor.execute("SELECT * FROM t WHERE a = ?", (name,))',
        'cursor.execute("SELECT * FROM t WHERE a = %s", [name])',
        'cursor.execute("SELECT * FROM t WHERE a = :name", {"name": name})',
        'cursor.executemany("INSERT INTO t VALUES (?)", [(name,)])',
        'cursor.execute(f"SELECT * FROM t WHERE id = {int(name)}")',
        'cursor.execute("SELECT * FROM t ORDER BY " + COLUMNS[name])',
        'cursor.execute("SELECT * FROM " + TABLE)',
        'session.execute(text("SELECT * FROM t WHERE a = :a").bindparams(a=name))',
        "session.execute(select(User).where(User.name == name))",
        "User.query.filter_by(name=name).first()",
    ],
)
def test_safe_sql(check, statement):
    assert check(SqlInjectionDetector, 'name = request.args["n"]', statement) == []


def test_sql_column_from_a_fixed_list(check):
    statements = [
        'column = request.args["sort"]',
        'if column not in {"name", "email"}:',
        "    abort(400)",
        'cursor.execute(f"SELECT * FROM users ORDER BY {column}")',
    ]
    assert check(SqlInjectionDetector, *statements) == []
    del statements[1:3]
    assert check(SqlInjectionDetector, *statements) == [(2, "high")]


# --- OS command injection ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        'os.system("ping " + host)',
        'os.popen(f"ping {host}")',
        'subprocess.run("ping " + host, shell=True)',
        'subprocess.Popen(f"ping {host}", shell=True)',
        'subprocess.check_output(args="ping %s" % host, shell=True)',
        'subprocess.call("ping " + host, shell=use_shell)',
        'subprocess.getoutput("ping " + host)',
        'subprocess.run(["/bin/sh", "-c", "ping " + host])',
    ],
)
def test_commands_with_a_shell(check, call):
    found = check(OsCommandInjectionDetector, 'host = request.args["h"]', call)
    assert found == [(2, "high")]


@pytest.mark.parametrize(
    "call",
    [
        'subprocess.run(["ping", "-c", "1", host])',
        'subprocess.run(["ping", host], shell=False)',
        'subprocess.run(["python", "tool.py", host])',
        "subprocess.run(shlex.split(host))",
        'subprocess.run("ping " + shlex.quote(host), shell=True)',
        'subprocess.run("uptime", shell=True)',
        'subprocess.run("cat", shell=True, input=host)',
        'os.system("uptime")',
        'os.system(f"kill {int(host)}")',
        'platform.system("ping " + host)',
    ],
)
def test_safe_commands(check, call):
    assert check(OsCommandInjectionDetector, 'host = request.args["h"]', call) == []


def test_command_with_a_function_parameter(check):
    header = "def run(command):"
    ping = 'os.system("ping " + command)'
    assert check(OsCommandInjectionDetector, ping, header=header) == [(1, "medium")]
    assert check(OsCommandInjectionDetector, "os.system(command)", header=header) == []


# --- Path traversal ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        "open(FOLDER + name)",
        'open(f"{FOLDER}/{name}")',
        "open(os.path.join(FOLDER, name), 'rb')",
        "(FOLDER / name).read_text()",
        "Path(FOLDER, name).open()",
        "os.remove(os.path.join(FOLDER, name))",
        "send_file(FOLDER + name)",
        'request.files["f"].save(os.path.join(FOLDER, name))',
    ],
)
def test_paths_with_untrusted_data(check, call):
    statements = ["from flask import send_file", "from pathlib import Path"]
    found = check(PathTraversalDetector, *statements, 'name = request.args["f"]', call)
    assert found == [(4, "high")]


@pytest.mark.parametrize(
    "statements",
    [
        ["path = (FOLDER / name).resolve()", "if not path.is_relative_to(FOLDER): abort(404)"],
        ["path = (FOLDER / name).resolve()", "if FOLDER not in path.parents: raise ValueError"],
        [
            "path = os.path.realpath(os.path.join(FOLDER, name))",
            "if not path.startswith(FOLDER + os.sep): return None",
        ],
        [
            "path = os.path.realpath(os.path.join(FOLDER, name))",
            "if os.path.commonpath([FOLDER, path]) != FOLDER: return None",
        ],
        ["path = os.path.join(FOLDER, os.path.basename(name))"],
        ["path = os.path.join(FOLDER, secure_filename(name))"],
        ["path = FILES[name]"],
        ['path = f"{FOLDER}/{int(name)}.pdf"'],
        ["path = FOLDER + '/logo.png'"],
    ],
)
def test_safe_paths(check, statements):
    found = check(
        PathTraversalDetector,
        "from werkzeug.utils import secure_filename",
        'name = request.args["f"]',
        *statements,
        "open(path)",
    )
    assert found == []


def test_a_path_check_without_resolve_is_not_enough(check):
    found = check(
        PathTraversalDetector,
        'path = os.path.join(FOLDER, request.args["f"])',
        "if not path.startswith(FOLDER): return None",
        "open(path)",
    )
    assert found == [(3, "high")]


def test_ordinary_file_access_is_not_reported(check):
    header = "def load(path):"
    assert check(PathTraversalDetector, "open(path)", header=header) == []
    assert check(PathTraversalDetector, "import sys", "open(sys.argv[1])") == []
    route = '@app.get("/files/{path}")\ndef load(path: str):'
    assert check(PathTraversalDetector, "open(path)", header=route) == [(2, "high")]


# --- Insecure deserialization ------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        "pickle.loads(data)",
        "pickle.load(io.BytesIO(data))",
        "pickle.Unpickler(io.BytesIO(data))",
        "yaml.load(data)",
        "yaml.load(data, Loader=yaml.Loader)",
        "yaml.load(data, yaml.UnsafeLoader)",
        "yaml.unsafe_load(data)",
    ],
)
def test_unsafe_functions_with_untrusted_data(check, call):
    statements = ["import io", "data = request.get_data()", call]
    assert check(InsecureDeserializationDetector, *statements) == [(3, "high")]


def test_the_confidence_depends_on_where_the_data_comes_from(check):
    header = "def load(data):"
    assert check(InsecureDeserializationDetector, "pickle.loads(data)", header=header) == [
        (1, "medium")
    ]
    assert check(InsecureDeserializationDetector, "pickle.load(cache_file)") == [(1, "low")]


@pytest.mark.parametrize(
    "call",
    [
        "yaml.safe_load(data)",
        "yaml.load(data, Loader=yaml.SafeLoader)",
        "yaml.load(data, yaml.CSafeLoader)",
        "json.loads(data)",
        "pickle.dumps(data)",
        "pickle.loads(b'N.')",
        "schema.load(data)",
    ],
)
def test_safe_loading(check, call):
    statements = ["import json", "data = request.get_data()", call]
    assert check(InsecureDeserializationDetector, *statements) == []


def test_a_directly_imported_function_is_found(make_source):
    code = "from pickle import loads as read\nread(data)\n"
    [finding] = InsecureDeserializationDetector().detect(make_source(code, Language.PYTHON))
    assert finding.line == 2


# --- Difficult input ---------------------------------------------------------------------------


@pytest.mark.parametrize("detector", DETECTORS.values())
@pytest.mark.parametrize(
    "code",
    [
        "",
        "x = " + "(" * 3000 + "1" + ")" * 3000,
        "pickle.loads(",
        "pickle.loads()\nos.system()\nopen()\nyaml.load(Loader=)\n",
        "subprocess.run(x for x in input())",
        "subprocess.run(*input(), **input())",
    ],
)
def test_strange_code_does_not_raise(make_source, detector, code):
    detector().detect(make_source("import pickle, os, yaml, subprocess\n" + code, Language.PYTHON))
