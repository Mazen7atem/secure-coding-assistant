"""Tests for all 4 JavaScript detectors and their vulnerable/fixed samples (M2-6, M2-7)."""

import pytest

from app.contracts.models import Confidence, Language
from app.detectors.javascript.code_injection import CodeInjectionDetector
from app.detectors.javascript.cross_site_scripting import CrossSiteScriptingDetector
from app.detectors.javascript.open_redirect import OpenRedirectDetector
from app.detectors.javascript.weak_cryptography import WeakCryptographyDetector
from app.paths import REPO_ROOT

JS_SAMPLES = [
    (CrossSiteScriptingDetector, "cross_site_scripting.js", 4),
    (CodeInjectionDetector, "code_injection.js", 3),
    (OpenRedirectDetector, "open_redirect.js", 3),
    (WeakCryptographyDetector, "weak_cryptography.js", 4),
]


def _scan_sample(make_source, detector_cls, kind: str, filename: str):
    path = REPO_ROOT / "samples" / kind / "javascript" / filename
    source = make_source(path.read_text(encoding="utf-8"), Language.JAVASCRIPT, path=str(path))
    return detector_cls().detect(source)


@pytest.mark.parametrize(("detector_cls", "filename", "expected_line"), JS_SAMPLES)
def test_vulnerable_sample_is_detected_at_the_right_line(
    make_source, detector_cls, filename, expected_line
):
    findings = _scan_sample(make_source, detector_cls, "vulnerable", filename)
    assert [f.line for f in findings] == [expected_line]
    assert findings[0].rule_id == detector_cls.rule_id
    assert findings[0].confidence is Confidence.HIGH


@pytest.mark.parametrize(("detector_cls", "filename", "_expected_line"), JS_SAMPLES)
def test_fixed_sample_is_clean(make_source, detector_cls, filename, _expected_line):
    findings = _scan_sample(make_source, detector_cls, "fixed", filename)
    assert findings == []


# --- Cross-site scripting (XSS) edge cases ---


def test_xss_detects_dom_sinks_and_builds_trace(make_source):
    code = (
        "const msg = location.hash;\n"
        "el.insertAdjacentHTML('beforeend', msg);\n"
        "document.write(msg);\n"
    )
    findings = CrossSiteScriptingDetector().detect(make_source(code, Language.JAVASCRIPT))
    assert [f.line for f in findings] == [2, 3]
    assert findings[0].trace[0].line == 1
    assert findings[0].trace[-1].line == 2


def test_xss_ignores_static_strings_and_dompurify(make_source):
    code = (
        "el.innerHTML = '<p>Static text</p>';\n"
        "const clean = DOMPurify.sanitize(userHtml);\n"
        "el.innerHTML = clean;\n"
        "el.insertAdjacentHTML('beforeend', DOMPurify.sanitize(userHtml));\n"
    )
    assert CrossSiteScriptingDetector().detect(make_source(code, Language.JAVASCRIPT)) == []


# --- Code injection edge cases ---


def test_code_injection_detects_function_ctor_and_string_timers(make_source):
    code = (
        "const cmd = req.body.cmd;\n"
        "const fn = new Function(cmd);\n"
        "setTimeout('doSomething(' + cmd + ')', 100);\n"
    )
    findings = CodeInjectionDetector().detect(make_source(code, Language.JAVASCRIPT))
    assert [f.line for f in findings] == [2, 3]


def test_code_injection_ignores_function_callback_timers(make_source):
    code = (
        "const handler = () => console.log('ok');\n"
        "setTimeout(() => console.log('ok'), 100);\n"
        "setInterval(handler, 500);\n"
    )
    assert CodeInjectionDetector().detect(make_source(code, Language.JAVASCRIPT)) == []


# --- Open redirect edge cases ---


def test_open_redirect_detects_express_status_and_browser_location(make_source):
    code = (
        "const target = req.query.url;\n"
        "res.redirect(302, target);\n"
        "window.location.href = target;\n"
        "location.assign(target);\n"
    )
    findings = OpenRedirectDetector().detect(make_source(code, Language.JAVASCRIPT))
    assert [f.line for f in findings] == [2, 3, 4]


def test_open_redirect_ignores_static_paths_and_allowlists(make_source):
    code = (
        "const ROUTES = { a: '/a', b: '/b' };\n"
        "res.redirect('/login');\n"
        "window.location.href = ROUTES[key] ?? '/a';\n"
    )
    assert OpenRedirectDetector().detect(make_source(code, Language.JAVASCRIPT)) == []


# --- Weak cryptography edge cases ---


def test_weak_crypto_detects_weak_hashes_ciphers_and_subtle_digest(make_source):
    code = (
        "crypto.createHash('sha1');\n"
        "crypto.createHmac('md5', secret);\n"
        "crypto.createCipher('aes192', secret);\n"
        "crypto.createCipheriv('aes-256-ecb', key, null);\n"
        "crypto.createCipheriv('des-cbc', key, iv);\n"
        "crypto.subtle.digest('SHA-1', data);\n"
    )
    findings = WeakCryptographyDetector().detect(make_source(code, Language.JAVASCRIPT))
    assert [f.line for f in findings] == [1, 2, 3, 4, 5, 6]


def test_weak_crypto_ignores_modern_algorithms(make_source):
    code = (
        "crypto.createHash('sha256').update(data).digest('hex');\n"
        "crypto.createCipheriv('aes-256-gcm', key, iv);\n"
        "crypto.subtle.digest('SHA-256', data);\n"
    )
    assert WeakCryptographyDetector().detect(make_source(code, Language.JAVASCRIPT)) == []


# --- Variables: which value can a variable have at this place? ---


@pytest.fixture
def lines(make_source):
    def run(detector_cls, code):
        findings = detector_cls().detect(make_source(code, Language.JAVASCRIPT))
        return [finding.line for finding in findings]

    return run


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        # A variable in one function does not affect another function.
        (
            "function b(req, res) { const x = req.query.u;\nres.redirect(x); }\n"
            "function a() { const x = '/home'; use(x); }",
            [2],
        ),
        (
            "function b(res) { const x = '/home';\nres.redirect(x); }\n"
            "function a(req) { const x = req.query.a; use(x); }",
            [],
        ),
        # Only an assignment before the redirect counts.
        ("let u = req.query.u;\nres.redirect(u);\nu = '/x';", [2]),
        ("let u = req.query.u;\nu = '/x';\nres.redirect(u);", []),
        # A parameter hides an outer variable with the same name.
        ("const x = '/home';\nfunction f(x) {\nres.redirect(x); }", [3]),
        ("const x = '/home';\nfunction f(req) { const { x } = req.query;\nres.redirect(x); }", [3]),
        # An assignment that may be skipped does not replace the old value.
        ("let u = req.query.u;\nif (!u) { u = '/home'; }\nres.redirect(u);", [3]),
        ("let u = '/home';\nif (a) { u = req.query.u; }\nres.redirect(u);", [3]),
        ("let u;\nif (a) { u = '/x'; } else { u = '/y'; }\nres.redirect(u);", []),
        ("let u = req.query.u;\nif (!ALLOWED.includes(u)) { u = '/home'; }\nres.redirect(u);", []),
        ("function f(u) { if (!u) u = '/home';\nres.redirect(u); }", [2]),
        # const and let end with their block.
        ("const u = '/a';\n{ const u = req.query.u;\nres.redirect(u); }\nres.redirect(u);", [3]),
        # A nested function sees the variables around it.
        ("const u = req.query.u;\nrun(() => {\nres.redirect(u); });", [3]),
        ("const u = '/home';\nrun(() => {\nres.redirect(u); });", []),
        ("let u = '/home';\nrun(() => {\nres.redirect(u); });\nu = req.query.u;", [3]),
        # The end of a loop comes before its next round.
        ("let u = '/home';\nfor (const a of b) {\nres.redirect(u);\nu = a.url; }", [3]),
    ],
)
def test_the_value_of_a_variable_depends_on_the_place(lines, code, expected):
    assert lines(OpenRedirectDetector, code) == expected


def test_text_that_is_added_later_counts(lines):
    code = (
        "let html = DOMPurify.sanitize(comment);\n"
        "box.innerHTML = html;\n"
        "html += location.hash;\n"
        "box.innerHTML = html;\n"
        "let list = '<ul>';\n"
        "list += '</ul>';\n"
        "box.innerHTML = list;\n"
    )
    assert lines(CrossSiteScriptingDetector, code) == [4]


def test_the_trace_follows_a_variable_that_is_changed(make_source):
    code = "let u = req.query.u;\nu = u.trim();\nres.redirect(u);\n"
    [finding] = OpenRedirectDetector().detect(make_source(code, Language.JAVASCRIPT))
    assert finding.confidence is Confidence.HIGH
    assert [step.line for step in finding.trace] == [1, 2, 3]


def test_timers_with_a_function_from_outside_are_not_reported(lines):
    code = (
        "function wait(callback) {\n"
        "  setTimeout(callback, 100);\n"
        "  const { onClose } = options;\n"
        "  setTimeout(onClose, 100);\n"
        "}\n"
        "const text = 'run()';\n"
        "setTimeout(text, 100);\n"
    )
    assert lines(CodeInjectionDetector, code) == [7]


# --- Sanitized parts ---


@pytest.mark.parametrize(
    ("value", "is_safe"),
    [
        ("'<b>' + DOMPurify.sanitize(location.hash) + '</b>'", True),
        ("`<b>${DOMPurify.sanitize(location.hash)}</b>`", True),
        ("ok ? DOMPurify.sanitize(text) : ''", True),
        ("DOMPurify.sanitize(text) || '<i>empty</i>'", True),
        ("'<b>' + clean + clean", True),
        ("'<b>' + DOMPurify.sanitize(text) + location.hash", False),
        ("`${DOMPurify.sanitize(text)}${location.hash}`", False),
        ("ok ? DOMPurify.sanitize(text) : text", False),
        ("clean + other", False),
    ],
)
def test_xss_checks_every_part_of_the_html(lines, value, is_safe):
    code = f"const clean = escapeHtml(text);\nbox.innerHTML = {value};\n"
    assert lines(CrossSiteScriptingDetector, code) == ([] if is_safe else [2])


# --- Difficult input ---


@pytest.mark.parametrize(
    ("detector_cls", "code"),
    [
        (CrossSiteScriptingDetector, "box.innerHTML = " + "(" * 3000 + "text" + ")" * 3000),
        (CrossSiteScriptingDetector, "box.innerHTML = " + "'a' + " * 3000 + "text"),
        (CodeInjectionDetector, "eval(" + "(" * 3000 + "text" + ")" * 3000 + ")"),
        (OpenRedirectDetector, "res.redirect(" + "(" * 3000 + "url" + ")" * 3000 + ")"),
        (OpenRedirectDetector, "res.redirect(" + "a || " * 3000 + "url)"),
        (WeakCryptographyDetector, "(" * 3000 + "crypto.createHash('md5')" + ")" * 3000),
        (
            OpenRedirectDetector,
            "const a0 = url;"
            + "".join(f"const a{n} = a{n - 1};" for n in range(1, 3000))
            + "res.redirect(a2999)",
        ),
    ],
)
def test_deeply_nested_code_is_still_scanned(lines, detector_cls, code):
    assert lines(detector_cls, code) == [1]


def test_long_static_text_is_safe(lines):
    assert lines(CrossSiteScriptingDetector, "box.innerHTML = " + "'a' + " * 3000 + "'b'") == []


def test_the_snippet_is_right_after_unusual_line_separators(make_source):
    # A form feed and U+2028 do not start a new line for tree-sitter.
    code = "a;\n\x0c\nb;\u2028\neval(text);\n"
    [finding] = CodeInjectionDetector().detect(make_source(code, Language.JAVASCRIPT))
    assert (finding.line, finding.snippet) == (4, "eval(text);")
