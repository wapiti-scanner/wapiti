from unittest.mock import MagicMock

import pytest
import httpx2

from wapitiCore.attack.modules.passive.mod_unsecure_password import ModuleUnsecurePassword
from wapitiCore.definitions.cleartext_password_submission import CleartextPasswordSubmissionFinding
from wapitiCore.language.vulnerability import HIGH_LEVEL, MEDIUM_LEVEL
from wapitiCore.net import Request, Response

# Patch log_red to avoid polluting test output
from wapitiCore.attack.modules.passive import mod_unsecure_password

# pylint: disable=redefined-outer-name

mod_unsecure_password.log_red = MagicMock()

URL_HTTP = "http://example.com/form"
URL_HTTPS = "https://example.com/form"


def create_mock_objects(url: str, html_content: str):
    """Helper to create Request and Response objects with given HTML content."""
    req = Request(path=url, method="GET")
    resp_obj = httpx2.Response(
        status_code=200,
        content=html_content.encode("utf-8"),
        headers={"Content-Type": "text/html"}
    )
    resp = Response(url=url, response=resp_obj)
    return req, resp


@pytest.fixture
def module():
    """Provide a fresh instance of the module for each test."""
    return ModuleUnsecurePassword()


@pytest.mark.parametrize(
    "url,html_content,expected_count,expected_severity",
    [
        # 1) HTTP form with password field -> should report 1 vulnerability
        (
            URL_HTTP,
            """<form action="/login" method="post">
                   <input type="password" name="pwd" />
                   <input type="submit" />
               </form>""",
            1,
            HIGH_LEVEL,
        ),
        # 2) HTTPS form with password field -> no vulnerability
        (
            URL_HTTPS,
            """<form action="/login" method="post">
                   <input type="password" name="pwd" />
               </form>""",
            0,
            None,
        ),
        # 3) HTTPS page whose form submits to HTTP -> password sent in clear text
        (
            URL_HTTPS,
            """<form action="http://example.com/login" method="post">
                   <input type="password" name="pwd" />
               </form>""",
            1,
            HIGH_LEVEL,
        ),
        # 4) HTTP page whose form submits to HTTPS -> the password is not sent
        #    in clear text, but the form itself can be tampered with (SSLStrip)
        (
            URL_HTTP,
            """<form action="https://example.com/login" method="post">
                   <input type="password" name="pwd" />
               </form>""",
            1,
            MEDIUM_LEVEL,
        ),
        # 5) HTTP page with a javascript: action -> iter_forms() gives an empty
        #    target, fall back to the scheme of the page
        (
            URL_HTTP,
            """<form action="javascript:login()" method="post">
                   <input type="password" name="pwd" />
               </form>""",
            1,
            HIGH_LEVEL,
        ),
        # 6) HTTPS page with a javascript: action -> same fallback, no finding
        (
            URL_HTTPS,
            """<form action="javascript:login()" method="post">
                   <input type="password" name="pwd" />
               </form>""",
            0,
            None,
        ),
        # 7) HTTP form without password field -> no vulnerability
        (
            URL_HTTP,
            """<form action="/search" method="get">
                   <input type="text" name="q" />
               </form>""",
            0,
            None,
        ),
    ],
)
def test_module_unsecure_password(module, url, html_content, expected_count, expected_severity):
    req, resp = create_mock_objects(url, html_content)
    vulns = list(module.analyze(req, resp))

    assert len(vulns) == expected_count
    if expected_count > 0:
        v = vulns[0]
        assert v.finding_class == CleartextPasswordSubmissionFinding
        assert v.severity == expected_severity
        assert "Password field" in v.info


def test_module_unsecure_password_deduplication(module):
    """Same vulnerable form should only be reported once."""
    html = """<form action="/login" method="post">
                 <input type="password" name="pwd" />
              </form>"""

    req1, resp1 = create_mock_objects(URL_HTTP, html)
    req2, resp2 = create_mock_objects(URL_HTTP, html)

    vulns1 = list(module.analyze(req1, resp1))
    assert len(vulns1) == 1  # First time: reported

    vulns2 = list(module.analyze(req2, resp2))
    assert len(vulns2) == 0  # Second time: deduplicated


def test_module_unsecure_password_dedup_ignores_query_string(module):
    """The same page reached with different query strings is reported only once."""
    html = """<form action="/login" method="post">
                 <input type="password" name="pwd" />
              </form>"""

    req1, resp1 = create_mock_objects("http://example.com/Login.asp?RetURL=%2FDefault.asp", html)
    req2, resp2 = create_mock_objects("http://example.com/Login.asp?RetURL=%2FSearch.asp", html)

    vulns1 = list(module.analyze(req1, resp1))
    assert len(vulns1) == 1
    # Dedup ignores the query string, but the exact URL is still displayed.
    assert vulns1[0].info.endswith(req1.url)
    assert "RetURL=%2FDefault.asp" in vulns1[0].info

    vulns2 = list(module.analyze(req2, resp2))
    assert len(vulns2) == 0  # Same page, different query string -> suppressed


def test_module_unsecure_password_multiple_fields(module):
    """If a form has multiple password fields, each should be reported."""
    html = """<form action="/register" method="post">
                 <input type="password" name="pwd1" />
                 <input type="password" name="pwd2" />
              </form>"""

    req, resp = create_mock_objects(URL_HTTP, html)
    vulns = list(module.analyze(req, resp))

    assert len(vulns) == 2
    names = [v.parameter for v in vulns]
    assert {"pwd1", "pwd2"} == set(names)


def test_module_unsecure_password_formaction_to_http(module):
    """A submit button formaction to HTTP sends the password in clear text,
    even when the form action itself is HTTPS."""
    html = """<form action="https://example.com/login" method="post">
                 <input type="password" name="pwd" />
                 <input type="submit" formaction="http://example.com/login" />
              </form>"""
    req, resp = create_mock_objects(URL_HTTPS, html)
    assert len(list(module.analyze(req, resp))) == 1


def test_module_unsecure_password_https_page_to_http_names_the_target(module):
    """The finding must name the HTTP target, not only the HTTPS page URL."""
    html = """<form action="http://example.com/login" method="post">
                 <input type="password" name="pwd" />
              </form>"""
    req, resp = create_mock_objects(URL_HTTPS, html)
    vulns = list(module.analyze(req, resp))
    assert len(vulns) == 1
    assert vulns[0].severity == HIGH_LEVEL
    assert "http://example.com/login" in vulns[0].info
    assert URL_HTTPS in vulns[0].info


def test_module_unsecure_password_target_with_braces(module):
    """A form target holding braces comes from the scanned page: it must be
    reported as-is, not read as a format placeholder (KeyError)."""
    html = """<form action="/users/{id}" method="post">
                 <input type="password" name="pwd" />
              </form>"""
    req, resp = create_mock_objects(URL_HTTP, html)
    vulns = list(module.analyze(req, resp))
    assert len(vulns) == 1
    assert vulns[0].severity == HIGH_LEVEL
    assert "{id}" in vulns[0].info


def test_module_unsecure_password_https_form_does_not_hide_http_form(module):
    """On an HTTP page, an HTTPS form (medium) followed by an HTTP form
    (high) with the same method and field name must report both."""
    html = """<form action="https://example.com/login" method="post">
                 <input type="password" name="pwd" />
              </form>
              <form action="http://example.com/login" method="post">
                 <input type="password" name="pwd" />
              </form>"""
    req, resp = create_mock_objects(URL_HTTP, html)
    vulns = list(module.analyze(req, resp))
    assert [v.severity for v in vulns] == [MEDIUM_LEVEL, HIGH_LEVEL]
