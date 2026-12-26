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
