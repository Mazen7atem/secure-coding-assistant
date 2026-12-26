"""Tests for the taint tracking (M1-4)."""

import pytest

from app.contracts.models import Confidence, Language
from app.engine.taint import ANY_ARGUMENT, RECEIVER, TaintSpec, find_flows

PYTHON_SPEC = TaintSpec(
    sources=frozenset({"request.args", "input()"}),
    sinks={"*.execute": (0, "sql"), "os.system": ANY_ARGUMENT},
    sanitizers=frozenset({"shlex.quote"}),
)
PATH_SPEC = TaintSpec(
    sources=frozenset({"request.args"}),
    sinks={"open": (0, "file"), "*.read_text": (RECEIVER,)},
    guards=frozenset({"*.is_relative_to", "*.startswith", "os.path.commonpath", "*.parents"}),
    normalizers=frozenset({"*.resolve", "os.path.realpath"}),
)
JAVASCRIPT_SPEC = TaintSpec(
    sources=frozenset({"req.query", "location.hash"}),
    sinks={"eval": (0,), "*.innerHTML": ANY_ARGUMENT, "*.redirect": (0,)},
    sanitizers=frozenset({"DOMPurify.sanitize"}),
)
C_SPEC = TaintSpec(
    sources=frozenset({"argv", "getenv()"}),
    sinks={"system": (0,), "printf": (0,)},
    sanitizers=frozenset({"escape_shell"}),
    filled_arguments={"fgets": (0,)},
)


@pytest.fixture
def flows(make_source):
    def run(code, spec=PYTHON_SPEC, language=Language.PYTHON):
        return find_flows(make_source(code, language), spec)

    return run


@pytest.fixture
def lines(flows):
    """Return only the lines of the sinks that untrusted data reaches."""

    def run(*args, **kwargs):
        return [flow.sink.start_point.row + 1 for flow in flows(*args, **kwargs)]

    return run


def body(*statements):
    """Put statements in a function. The first one is on line 2."""
    return "def view():\n" + "".join(f"    {line}\n" for line in statements)


# --- The trace ---------------------------------------------------------------------------------


def test_the_trace_goes_from_source_to_sink(flows):
    code = body(
        'user_id = request.args.get("id")',
        "copy = user_id",
        'query = "SELECT * FROM users WHERE id = " + copy',
        "cursor.execute(query)",
    )
    [flow] = flows(code)

    assert [(step.line, step.description) for step in flow.trace] == [
        (2, 'Untrusted input: request.args.get("id")'),
        (3, "Stored in `copy`"),
        (4, "Joined into the text in `query`"),
        (5, "Reaches cursor.execute()"),
    ]
    assert flow.confidence is Confidence.HIGH
    assert flow.in_text
    assert not flow.from_parameter


def test_a_very_long_trace_is_shortened(flows):
    code = body("x = input()", *["x += input()"] * 200, "os.system(x)")
    [flow] = flows(code)
    assert len(flow.trace) < 50
    assert flow.trace[0].line == 2
    assert flow.trace[-1].line == 203


# --- How data moves ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        '"id = " + name',
        'f"id = {name}"',
        '"id = %s" % name',
        '"id = %s, %s" % (1, name)',
        '"id = {}".format(name)',
        '"id = {n}".format(n=name)',
        '" ".join(["id", name])',
        "str(name)",
        "name.strip().lower()",
        "name[1:]",
        "name or 'none'",
        "name if ready else 'none'",
        "[part for part in name.split()]",
        '("a" "b" f"{name}")',
    ],
)
def test_the_data_is_followed_through(lines, value):
    assert lines(body("name = input()", f"text = {value}", "os.system(text)")) == [4]


@pytest.mark.parametrize(
    "value",
    [
        "shlex.quote(name)",
        '"ls " + shlex.quote(name)',
        "int(name)",
        "len(name)",
        "name == 'admin'",
        "not name",
        "ALLOWED[name]",
        "ALLOWED.get(name, 'ls')",
        "name if name in ALLOWED else 'ls'",
        "[part for part in name.split() if part in ALLOWED]",
        "'ls'",
    ],
)
def test_the_result_is_clean(lines, value):
    assert lines(body("name = input()", f"text = {value}", "os.system(text)")) == []


def test_a_number_from_flask_is_clean(lines):
    assert lines(body('n = request.args.get("n", type=int)', "os.system(f'{n}')")) == []
    assert lines(body('n = request.args.get("n", type=str)', "os.system(f'{n}')")) == [3]


def test_other_ways_to_assign(lines):
    code = body(
        "a, b = input(), 'ls'",
        "os.system(a)",  # 3
        "os.system(b)",
        "a, b = b, a",
        "os.system(a)",
        "os.system(b)",  # 7
        "command = 'ls '",
        "command += b",
        "os.system(command)",  # 10
        "if (text := input()):",
        "    os.system(text)",  # 12
        "parts = ['ls']",
        "parts.append(text)",
        "os.system(' '.join(parts))",  # 15
        "self.name = text",
        "os.system(self.name)",  # 17
        "os.system(self.other)",
        "for item in text.split():",
        "    os.system(item)",  # 20
        "data = {}",
        "data['a'] = text",
        "data['b'] = 'x'",
        "os.system(data['a'])",  # 24
    )
    assert lines(code) == [3, 7, 10, 12, 15, 17, 20, 24]


def test_an_unknown_function_lowers_the_confidence(flows):
    [flow] = flows(body("os.system(helper(input()))"))
    assert flow.confidence is Confidence.MEDIUM
    assert "helper()" in flow.trace[1].description


# --- Order, functions and branches -------------------------------------------------------------


def test_statements_count_in_order(lines):
    assert lines(body("x = input()", "os.system(x)", "x = 'ls'")) == [3]
    assert lines(body("x = input()", "x = 'ls'", "os.system(x)")) == []
    assert lines(body("x = 'ls'", "os.system(x)", "x = input()")) == []


def test_a_variable_does_not_affect_another_function(lines):
    code = (
        "def a():\n    x = input()\n    use(x)\n"
        "def b():\n    x = 'ls'\n    os.system(x)\n"
        "def c():\n    os.system(x)\n"
        "def d():\n    x = input()\n    def inner():\n        os.system(x)\n    os.system(x)\n"
    )
    assert lines(code) == [13]


def test_code_outside_functions_is_also_read(lines):
    assert lines("x = input()\nos.system(x)\n") == [2]


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        (["if a:", "    x = 'ls'", "os.system(x)"], [5]),
        (["if a:", "    x = 'ls'", "else:", "    x = 'cd'", "os.system(x)"], []),
        (["if a:", "    x = 'ls'", "elif b:", "    x = 'cd'", "os.system(x)"], [7]),
        (["try:", "    x = load()", "except OSError:", "    pass", "os.system(x)"], [7]),
        (["try:", "    x = load()", "except OSError:", "    return", "os.system(x)"], []),
        (["x = 'ls'", "while a:", "    os.system(x)", "    x = input()"], [5]),
        (["for i in a:", "    x = 'ls'", "    break", "os.system(x)"], [6]),
        (["x = 'ls'", "for i in a:", "    x = input()", "    break", "os.system(x)"], [7]),
        (["match a:", "    case 1:", "        x = 'ls'", "os.system(x)"], [6]),
    ],
)
def test_branches(lines, statements, expected):
    assert lines(body("x = input()", *statements)) == expected


@pytest.mark.parametrize(
    ("statements", "expected"),
    [
        (["if x not in ALLOWED:", "    return", "os.system(x)"], []),
        (["if x not in ALLOWED:", "    abort(400)", "os.system(x)"], []),
        (["if x not in ALLOWED:", "    log(x)", "os.system(x)"], [5]),
        (["if x in ALLOWED:", "    os.system(x)", "os.system(x)"], [5]),
        (["if not (x in ALLOWED and a):", "    raise ValueError", "os.system(x)"], []),
        (["if x in ALLOWED or a:", "    os.system(x)"], [4]),
        (["if x == 'ls':", "    os.system(x)"], []),
        (["if x != 'ls':", "    os.system(x)"], [4]),
        (["if ';' not in x:", "    os.system(x)"], [4]),
        (["if x in input():", "    os.system(x)"], [4]),
        (["if x in request.args:", "    os.system(x)"], [4]),
        (["if x == f'{x}':", "    os.system(x)"], [4]),
        (["if not x.isalnum():", "    return", "os.system(x)"], []),
        (["if x.isalnum():", "    pass", "os.system(x)"], [5]),
        (["while x not in ALLOWED:", "    x = input()", "os.system(x)"], []),
    ],
)
def test_checks_against_a_list(lines, statements, expected):
    assert lines(body("x = input()", *statements)) == expected


# --- Guards that need a normalizer -------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "check", "expected"),
    [
        ("(BASE / name).resolve()", "not path.is_relative_to(BASE)", []),
        ("(BASE / name).resolve()", "BASE not in path.parents", []),
        ("os.path.realpath(os.path.join(BASE, name))", "not path.startswith(BASE)", []),
        ("os.path.realpath(BASE + name)", "os.path.commonpath([BASE, path]) != BASE", []),
        # Without resolve(), "/files/../secret" still starts with "/files".
        ("BASE / name", "not path.is_relative_to(BASE)", [5]),
        ("os.path.join(BASE, name)", "not path.startswith(BASE)", [5]),
        ("BASE / name", "not path.resolve().is_relative_to(BASE)", []),
        # A check that does not say anything about the folder.
        ("(BASE / name).resolve()", "not path.exists()", [5]),
        ("(BASE / name).resolve()", "path.is_relative_to(BASE)", [5]),
    ],
)
def test_a_path_guard_needs_a_normalized_path(lines, path, check, expected):
    code = body('name = request.args["f"]', f"path = {path}", f"if {check}: return", "open(path)")
    assert lines(code, PATH_SPEC) == expected


def test_a_checked_path_is_unsafe_again_after_joining(lines):
    code = body(
        "path = os.path.realpath(request.args['a'])",
        "path = path + request.args['b']",
        "if not path.startswith(BASE): return",
        "open(path)",
    )
    assert lines(code, PATH_SPEC) == [5]


# --- Sources and sinks -------------------------------------------------------------------------


def test_only_the_dangerous_arguments_count(lines):
    code = body(
        "x = input()",
        "cursor.execute('SELECT ?', (x,))",
        "cursor.execute('SELECT ?', params=x)",
        "cursor.execute(sql=x)",
        "db.session().execute(x)",
    )
    assert lines(code) == [5, 6]


def test_the_object_itself_can_be_the_dangerous_part(lines):
    code = body("path = Path(request.args['f'])", "path.read_text()", "other.read_text(path)")
    assert lines(code, PATH_SPEC) == [3]


@pytest.mark.parametrize(
    "code",
    [
        "from os import system\nsystem(input())",
        "from os import system as run\nrun(input())",
        "import os as o\no.system(input())",
        "import os.path\nos.system(input())",
        "import os\nfrom flask import request as r\nos.system(r.args['x'])",
        "import flask, os\nos.system(flask.request.args['x'])",
    ],
)
def test_imports_are_resolved(lines, code):
    assert lines(code) == [code.count("\n") + 1]


def test_an_imported_function_with_the_same_name_is_not_a_sink(lines):
    code = "from tools import open\nopen(request.args['f'])\n"
    assert lines(code, PATH_SPEC) == []


def test_parameters_of_a_web_route_are_sources(flows):
    code = (
        '@app.route("/<name>/<int:number>")\n'
        "def view(name, number):\n"
        "    os.system(name)\n"
        "    os.system(f'{number}')\n"
        '@api.get("/{name}")\n'
        "async def view(name: str, number: int, db: Session = Depends(get_db)):\n"
        "    os.system(name)\n"
        "    os.system(f'{number} {db}')\n"
    )
    found = flows(code)
    assert [flow.sink.start_point.row + 1 for flow in found] == [3, 7]
    assert {flow.confidence for flow in found} == {Confidence.HIGH}


def test_other_parameters_are_sources_only_on_request(flows):
    code = "def ping(self, host, count: int = 1):\n    os.system('ping ' + host + str(count))\n"
    assert flows(code) == []

    spec = TaintSpec(PYTHON_SPEC.sources, PYTHON_SPEC.sinks, parameters_are_sources=True)
    [flow] = flows(code, spec)
    assert flow.from_parameter
    assert flow.confidence is Confidence.MEDIUM
    assert flow.trace[0].line == 1


# --- JavaScript --------------------------------------------------------------------------------


def test_javascript(flows):
    code = """function show(req, res) {
  const { name } = req.query;
  let html = `<b>${name}</b>`;
  box.innerHTML = html;
  html = DOMPurify.sanitize(html);
  box.innerHTML = html;
}
const other = (html) => { box.innerHTML = html; };
"""
    [flow] = flows(code, JAVASCRIPT_SPEC, Language.JAVASCRIPT)
    assert [(step.line, step.description) for step in flow.trace] == [
        (2, "Untrusted input: req.query"),
        (3, "Joined into the text in `html`"),
        (4, "Reaches box.innerHTML"),
    ]


def test_javascript_order_functions_and_checks(lines):
    code = """function a(req, res) { let u = req.query.u; res.redirect(u); u = '/x'; }
function b(req, res) { let u = '/x'; res.redirect(u); }
function c(req, res) {
  const u = req.query.u;
  if (!ALLOWED.includes(u)) { return; }
  res.redirect(u);
}
function d(req, res) {
  const u = req.query.u;
  if (u !== '/a' && u !== '/b') throw new Error();
  res.redirect(u);
}
function e(req, res) {
  let u = req.query.u;
  switch (a) { case 1: u = '/x'; break; default: eval('1'); }
  res.redirect(u);
}
"""
    assert lines(code, JAVASCRIPT_SPEC, Language.JAVASCRIPT) == [1, 16]


# --- C -----------------------------------------------------------------------------------------


def test_c(flows):
    code = """int main(int argc, char **argv) {
  char line[80];
  char command[99];
  fgets(line, sizeof line, stdin);
  sprintf(command, "ls %s", line);
  system(command);
  char *safe = escape_shell(line);
  system(safe);
  printf("%s", line);
  printf(argv[1]);
  return 0;
}
void other(void) {
  char *command = "ls";
  system(command);
  system(getenv("CMD"));
}
"""
    found = flows(code, C_SPEC, Language.C)
    assert [flow.sink.start_point.row + 1 for flow in found] == [6, 10, 16]
    assert [(step.line, step.description) for step in found[0].trace] == [
        (4, "Untrusted input: fgets(line, sizeof line, stdin)"),
        (5, "Joined into the text in `command`"),
        (6, "Reaches system()"),
    ]


# --- Difficult input ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "language"),
    [
        ("x = " + "(" * 3000 + "input()" + ")" * 3000 + "\nos.system(x)\n", Language.PYTHON),
        ("x = input()" + " + 'a'" * 3000 + "\nos.system(x)\n", Language.PYTHON),
        ("x = input()\nos.system(x" + ".strip()" * 3000 + ")\n", Language.PYTHON),
        ("x = location.hash;\neval(" + "(" * 3000 + "x" + ")" * 3000 + ");", Language.JAVASCRIPT),
        (
            "x = location.hash;\neval(x); if (a) {}" + " else if (b) {}" * 3000,
            Language.JAVASCRIPT,
        ),
    ],
)
def test_deeply_nested_code_does_not_fail(lines, code, language):
    spec = PYTHON_SPEC if language is Language.PYTHON else JAVASCRIPT_SPEC
    assert lines(code, spec, language) == [2]


@pytest.mark.parametrize("language", list(Language))
@pytest.mark.parametrize(
    "code",
    ["", "x = ", "f(", "if", "a, = ", "def f(", "for (", "x.", "@app.route(", "[x for", "a ? : b"],
)
def test_broken_code_does_not_raise(flows, code, language):
    spec = TaintSpec(frozenset({"x"}), {"f": ANY_ARGUMENT}, parameters_are_sources=True)
    flows(code, spec, language)
    flows(f"{code}\nx = f(x)\n", spec, language)
