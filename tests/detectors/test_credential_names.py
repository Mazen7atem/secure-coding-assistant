"""Which names and values the credentials detector reports (M3-7). All values are fake."""

import pytest

from app.contracts.models import Language
from app.detectors.common.hardcoded_credentials import HardcodedCredentialsDetector

PYTHON, JAVASCRIPT, C = Language.PYTHON, Language.JAVASCRIPT, Language.C


@pytest.fixture
def found(make_source):
    def detect(code, language):
        source = make_source(code, language)
        assert not source.tree.root_node.has_error
        return len(HardcodedCredentialsDetector().detect(source))

    return detect


@pytest.mark.parametrize(
    ("language", "code"),
    [
        (PYTHON, 'ADMIN_PASSWORD = "not-a-real-one"'),
        (PYTHON, 'AWS_SECRET_ACCESS_KEY = "not-a-real-one"'),
        (PYTHON, 'stripeApiKey = "not-a-real-one"'),
        (PYTHON, 'connect(password="not-a-real-one")'),
        (PYTHON, 'def connect(password="not-a-real-one"): pass'),
        (PYTHON, 'def connect(password: str = "not-a-real-one"): pass'),
        (PYTHON, 'config["password"] = "not-a-real-one"'),
        (PYTHON, 'settings = {"db.password": "not-a-real-one"}'),
        (PYTHON, 'password = "password"'),
        (PYTHON, 'password = "not a real one"'),
        (PYTHON, 'token = "not-a-real-token-123"'),
        (JAVASCRIPT, "const password = `not-a-real-one`;"),
        (JAVASCRIPT, 'class A { password = "not-a-real-one"; }'),
        (JAVASCRIPT, 'class A { #clientSecret = "not-a-real-one"; }'),
        (JAVASCRIPT, 'config["password"] = "not-a-real-one";'),
        (JAVASCRIPT, 'function f(password = "not-a-real-one") {}'),
        (JAVASCRIPT, 'const c = { token: "not-a-real-token-123" };'),
        (C, 'char admin_password[] = "not-a-real-one";'),
        (C, 'struct login user = { .password = "not-a-real-one" };'),
        (C, '#define ADMIN_PASSWORD "not-a-real-one"\n'),
    ],
)
def test_a_credential_is_reported(found, language, code):
    assert found(code, language) == 1


@pytest.mark.parametrize(
    ("language", "code"),
    [
        (JAVASCRIPT, 'const rule = { token: "string" };'),
        (JAVASCRIPT, 'const rule = { token: "delimiter.parenthesis" };'),
        (JAVASCRIPT, 'const rule = { token: "@rematch" };'),
        (PYTHON, 'styles = {Token: "#ddd0c0"}'),
        (PYTHON, 'start_token = "<start>"'),
        (PYTHON, 'password = ":****"'),
        (PYTHON, 'apiKey = "apiKey"'),
        (PYTHON, 'forgot_password = "Did you forget your password?"'),
        (PYTHON, 'texts = {"Enter your password": "Passwort eingeben"}'),
        (PYTHON, 'config["password"] = os.environ["ADMIN_PASSWORD"]'),
        (JAVASCRIPT, "const password = `${prefix}-secret`;"),
        (PYTHON, 'password_field = "not-a-secret"'),
    ],
)
def test_other_text_is_not_reported(found, language, code):
    assert found(code, language) == 0
