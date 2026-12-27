"""Unit tests for the HTTP headers passive module.

Every test builds in-memory ``httpx2.Response`` objects. The autouse
``forbid_tcp_connect`` fixture rejects the TCP ``connect`` seam only for the
duration of a test and pytest's monkeypatch support undoes it afterwards;
DNS, UDP and other socket APIs are out of scope for this test-local guard.
"""
import socket
from unittest.mock import MagicMock

import httpx2
import pytest

from wapitiCore.net import Request, Response
from wapitiCore.attack.modules.passive.mod_http_headers import (
    ModuleHttpHeaders,
    HSTS_NOT_SET,
    XCONTENT_TYPE_NOT_SET,
    XFRAME_OPTIONS_NOT_SET,
    INVALID_HSTS,
    INVALID_XCONTENT_TYPE,
    INVALID_XFRAME_OPTIONS,
)
from wapitiCore.definitions.http_headers import (
    ClickjackingFinding,
    MimeTypeConfusionFinding,
    HstsFinding,
)
from wapitiCore.language.vulnerability import LOW_LEVEL

from wapitiCore.attack.modules.passive import mod_http_headers

# pylint: disable=redefined-outer-name

URL_HTTP = "http://example.com"
URL_HTTPS = "https://example.com"

VALID_X_HEADERS = {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}


def hsts_headers(value: str) -> dict:
    return {**VALID_X_HEADERS, "Strict-Transport-Security": value}


@pytest.fixture(autouse=True)
def patch_logs(monkeypatch):
    monkeypatch.setattr(mod_http_headers, "log_red", MagicMock())
    monkeypatch.setattr(mod_http_headers, "log_orange", MagicMock())


@pytest.fixture(autouse=True)
def forbid_tcp_connect(monkeypatch):
    """Reject the TCP connect seam for one test; monkeypatch restores it on teardown."""

    def _forbid_connect(self, address, *args, **kwargs):
        raise AssertionError(f"network access attempted from a test: {address!r}")

    monkeypatch.setattr(socket.socket, "connect", _forbid_connect)


@pytest.fixture
def module():
    return ModuleHttpHeaders()


def create_mock_objects(url: str, headers: dict | list[tuple[str, str]] | None = None):
    if headers is None:
        headers = {}

    req = Request(path=url, method="GET")
    resp_obj = httpx2.Response(
        status_code=200, headers=headers, content=b"<html></html>"
    )
    resp = Response(url=url, response=resp_obj)
    return req, resp


def test_network_guard_blocks_outbound_connect():
    """Positive control for the guard: no socket and no file descriptor is created."""
    with pytest.raises(AssertionError, match="network access attempted"):
        socket.socket.connect(object(), ("example.test", 443))


@pytest.mark.parametrize(
    "url,headers,expected_infos,expected_classes",
    [
        # 1) All headers missing on HTTPS -> 3 findings (XFO, XCTO, HSTS)
        (
            URL_HTTPS,
            {},
            [XFRAME_OPTIONS_NOT_SET, XCONTENT_TYPE_NOT_SET, HSTS_NOT_SET],
            [ClickjackingFinding, MimeTypeConfusionFinding, HstsFinding],
        ),
        # 2) Invalid X-Frame-Options, other headers are valid -> 1 finding
        (
            URL_HTTP,
            {"X-Frame-Options": "ALLOWALL", "X-Content-Type-Options": "nosniff"},
            [INVALID_XFRAME_OPTIONS],
            [ClickjackingFinding],
        ),
        # 3) Invalid X-Content-Type-Options, other headers are valid -> 1 finding
        (
            URL_HTTP,
            {"X-Content-Type-Options": "invalid", "X-Frame-Options": "DENY"},
            [INVALID_XCONTENT_TYPE],
            [MimeTypeConfusionFinding],
        ),
        # 4) Invalid HSTS on HTTPS, other headers are valid -> 1 finding
        (
            URL_HTTPS,
            hsts_headers("no-max-age"),
            [INVALID_HSTS],
            [HstsFinding],
        ),
    ],
)
def test_module_http_headers_findings(
    module, url, headers, expected_infos, expected_classes
):
    """Test different scenarios where one or more headers are missing or invalid."""
    req, resp = create_mock_objects(url, headers)
    vulns = list(module.analyze(req, resp))

    # Check that infos and finding classes match expectations exactly
    assert [v.info for v in vulns] == expected_infos
    assert [v.finding_class for v in vulns] == expected_classes
    assert all(v.severity == LOW_LEVEL for v in vulns)


def test_module_http_headers_all_ok(module):
    """If all headers are present and valid, no findings should be reported."""
    headers = hsts_headers("max-age=63072000")
    req, resp = create_mock_objects(URL_HTTPS, headers)
    assert not list(module.analyze(req, resp))


def test_module_http_headers_hsts_ignored_on_http(module):
    """HSTS must be ignored when scheme is HTTP, even if invalid."""
    headers = hsts_headers("no-max-age")
    req, resp = create_mock_objects(URL_HTTP, headers)
    assert not list(module.analyze(req, resp))


def test_module_http_headers_deduplication(module):
    """Repeated issues on the same netloc should be reported only once."""
    req1, resp1 = create_mock_objects(URL_HTTPS, {})
    assert len(list(module.analyze(req1, resp1))) == 3

    req2, resp2 = create_mock_objects(URL_HTTPS, {})
    assert not list(module.analyze(req2, resp2))


def test_module_http_headers_same_invalid_value_deduplicated(module):
    """Same header carrying the same invalid value on the same host -> reported once."""
    headers = {"X-Frame-Options": "ALLOWALL", "X-Content-Type-Options": "nosniff"}
    req1, resp1 = create_mock_objects(URL_HTTP, headers)
    req2, resp2 = create_mock_objects(URL_HTTP, headers)
    assert [v.info for v in module.analyze(req1, resp1)] == [INVALID_XFRAME_OPTIONS]
    assert not list(module.analyze(req2, resp2))  # identical posture -> deduplicated


def test_module_http_headers_distinct_invalid_values_reported(module):
    """Same header with two DIFFERENT invalid values on the same host -> both surface."""
    req1, resp1 = create_mock_objects(
        URL_HTTP, {"X-Frame-Options": "ALLOWALL", "X-Content-Type-Options": "nosniff"}
    )
    req2, resp2 = create_mock_objects(
        URL_HTTP, {"X-Frame-Options": "SOMETHING-ELSE", "X-Content-Type-Options": "nosniff"}
    )
    assert [v.info for v in module.analyze(req1, resp1)] == [INVALID_XFRAME_OPTIONS]
    # Different offending value -> distinct posture -> reported again.
    assert [v.info for v in module.analyze(req2, resp2)] == [INVALID_XFRAME_OPTIONS]


@pytest.mark.parametrize(
    "hsts_value",
    [
        # A single plain directive.
        "max-age=31536000",
        # The directive name is case-insensitive.
        "MAX-AGE=31536000",
        "Max-Age=31536000",
        # Whitespace around the name and the value is tolerated.
        "  max-age  =  31536000  ",
        # The value may be quoted.
        "max-age=\"31536000\"",
        # Leading zeroes still denote a positive lifetime.
        "max-age=00031536000",
        # Empty elements produced by trailing semicolons carry no directive.
        "max-age=31536000;",
        "max-age=31536000;;",
        # Unknown directives are ignored, whatever they contain.
        "max-age=31536000; includeSubDomains; preload",
        "max-age=31536000; includeSubDomains=1",
        "max-age=31536000; bad directive=x",
        "max-age=31536000; extension=a,b",
        "max-age=\"31536000\"; EXTENSION=Weird Value!!",
        # No int() conversion: a huge (but syntactically valid) delta-seconds value.
        pytest.param("max-age=" + "9" * 5000, id="huge_digits_without_int_conversion"),
    ],
)
def test_hsts_effective_policy_accepted(module, hsts_value):
    """A single positive ASCII max-age directive must not produce a finding."""
    req, resp = create_mock_objects(URL_HTTPS, hsts_headers(hsts_value))
    assert not list(module.analyze(req, resp))


@pytest.mark.parametrize(
    "hsts_value",
    [
        # Zero disables the policy.
        "max-age=0",
        "max-age=000",
        "max-age=\"0\"",
        "max-age= 0",
        # delta-seconds is 1*DIGIT: no sign, no letters, no empty value.
        "max-age=-1",
        "max-age=+1",
        "max-age=abc",
        "max-age=",
        "max-age=\"\"",
        "max-age",
        "includeSubDomains",
        # A quoted value must be properly closed (or not quoted at all).
        "max-age=\"31536000",
        "max-age=31536000\"",
        # Exactly one max-age directive is required.
        "max-age=1; max-age=0",
        "max-age=0; max-age=31536000",
        # Substring lookalikes are not a directive value.
        "max-age=31536000x",
        "max-age=31536000, max-age=0",
        "x-max-age=31536000",
    ],
)
def test_hsts_ineffective_policy_rejected(module, hsts_value):
    """Missing, duplicate or non-positive max-age must be reported as invalid."""
    req, resp = create_mock_objects(URL_HTTPS, hsts_headers(hsts_value))
    vulns = list(module.analyze(req, resp))
    assert [v.info for v in vulns] == [INVALID_HSTS]
    assert [v.finding_class for v in vulns] == [HstsFinding]
    assert all(v.severity == LOW_LEVEL for v in vulns)


@pytest.mark.parametrize(
    "hsts_value",
    [
        # Only max-age is read: the other directives are not validated at all.
        "max-age=10; bad directive=x",
        "max-age=10; extension=a; extension=b",
        "max-age=10; includeSubDomains=1",
        "max-age=10; includesubdomains",
        "max-age=10; extension=\"unterminated",
        "max-age=10; extension=[not a token]",
        "max-age=10; ; ; =",
    ],
)
def test_hsts_unknown_directives_ignored(module, hsts_value):
    """Unknown or malformed companion directives do not invalidate the policy."""
    req, resp = create_mock_objects(URL_HTTPS, hsts_headers(hsts_value))
    assert not list(module.analyze(req, resp))


def test_hsts_missing_reports_not_set(module):
    """A missing STS header keeps the existing 'not set' finding."""
    req, resp = create_mock_objects(URL_HTTPS, VALID_X_HEADERS)
    vulns = list(module.analyze(req, resp))
    assert [v.info for v in vulns] == [HSTS_NOT_SET]
    assert [v.finding_class for v in vulns] == [HstsFinding]


@pytest.mark.parametrize(
    "values,expected",
    [
        (["no-max-age", "max-age=31536000"], [INVALID_HSTS]),
        (["max-age=0", "max-age=31536000"], [INVALID_HSTS]),
        (["max-age=31536000", "no-max-age"], []),
        (["max-age=31536000", "max-age=0"], []),
    ],
)
def test_hsts_only_first_physical_header_is_processed(module, values, expected):
    """RFC 6797 section 8.1: later STS fields must not rescue or override the first."""
    headers = list(VALID_X_HEADERS.items())
    headers += [("Strict-Transport-Security", value) for value in values]
    req, resp = create_mock_objects(URL_HTTPS, headers)
    assert [v.info for v in module.analyze(req, resp)] == expected


def test_hsts_repeated_invalid_posture_deduplicated(module):
    """The same ineffective value on the same host is still reported only once."""
    headers = hsts_headers("max-age=0")
    req1, resp1 = create_mock_objects(URL_HTTPS, headers)
    req2, resp2 = create_mock_objects(URL_HTTPS, headers)
    assert [v.info for v in module.analyze(req1, resp1)] == [INVALID_HSTS]
    assert not list(module.analyze(req2, resp2))


def test_hsts_distinct_invalid_postures_reported(module):
    """Different ineffective values remain distinct postures for deduplication."""
    req1, resp1 = create_mock_objects(URL_HTTPS, hsts_headers("max-age=0"))
    req2, resp2 = create_mock_objects(URL_HTTPS, hsts_headers("max-age=-1"))
    assert [v.info for v in module.analyze(req1, resp1)] == [INVALID_HSTS]
    assert [v.info for v in module.analyze(req2, resp2)] == [INVALID_HSTS]


def test_hsts_valid_then_invalid_is_not_suppressed(module):
    """A valid positive policy must not consume the invalid-posture dedup slot."""
    req1, resp1 = create_mock_objects(URL_HTTPS, hsts_headers("max-age=31536000"))
    assert not list(module.analyze(req1, resp1))
    req2, resp2 = create_mock_objects(URL_HTTPS, hsts_headers("max-age=0"))
    assert [v.info for v in module.analyze(req2, resp2)] == [INVALID_HSTS]


def test_hsts_zero_ignored_on_http(module):
    """HSTS remains HTTPS-only; max-age=0 on plain HTTP must not produce a finding."""
    req, resp = create_mock_objects(URL_HTTP, hsts_headers("max-age=0"))
    assert not list(module.analyze(req, resp))


def test_hsts_zero_warning_is_meaningful(module):
    """The warning must not claim max-age is absent when the policy is merely zero."""
    req, resp = create_mock_objects(URL_HTTPS, hsts_headers("max-age=0"))
    vulns = list(module.analyze(req, resp))
    assert [v.info for v in vulns] == [INVALID_HSTS]
    assert "not found" not in vulns[0].info
    assert "max-age" in vulns[0].info


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Frame-Options": "SAMEORIGIN", "X-Content-Type-Options": "NoSniff"},
        {"X-Frame-Options": " deny ", "X-Content-Type-Options": " nosniff "},
        # Repeated headers are joined with a comma and browsers split on
        # commas: duplicates are honoured, and for X-Frame-Options several
        # different values block framing when one is DENY/SAMEORIGIN.
        {"X-Frame-Options": "SAMEORIGIN, SAMEORIGIN", "X-Content-Type-Options": "nosniff, nosniff"},
        {"X-Frame-Options": "SAMEORIGIN, DENY", "X-Content-Type-Options": "nosniff"},
        {"X-Frame-Options": "ALLOWALL, INVALID", "X-Content-Type-Options": "nosniff"},
        # The same thing with headers that are really repeated
        [
            ("X-Frame-Options", "SAMEORIGIN"),
            ("X-Frame-Options", "SAMEORIGIN"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Content-Type-Options", "nosniff"),
        ],
    ],
)
def test_x_headers_exact_values_accepted(module, headers):
    """The recognised X-Frame-Options / X-Content-Type-Options values, in any
    case and with surrounding whitespace, must not produce a finding."""
    req, resp = create_mock_objects(URL_HTTP, headers)
    assert not list(module.analyze(req, resp))


@pytest.mark.parametrize(
    "headers,expected_infos,expected_classes",
    [
        # Substring lookalikes are not the directive: browsers ignore a value
        # that is not exactly DENY/SAMEORIGIN resp. nosniff, so the page is
        # unprotected and the invalid value must be reported.
        (
            {"X-Frame-Options": "DENY-ALL", "X-Content-Type-Options": "nosniff"},
            [INVALID_XFRAME_OPTIONS],
            [ClickjackingFinding],
        ),
        (
            {"X-Frame-Options": "SAMEORIGIN; DENY", "X-Content-Type-Options": "nosniff"},
            [INVALID_XFRAME_OPTIONS],
            [ClickjackingFinding],
        ),
        (
            {"X-Frame-Options": "INVALID, OTHER", "X-Content-Type-Options": "nosniff"},
            [INVALID_XFRAME_OPTIONS],
            [ClickjackingFinding],
        ),
        (
            {"X-Frame-Options": "ALLOWALL", "X-Content-Type-Options": "nosniff"},
            [INVALID_XFRAME_OPTIONS],
            [ClickjackingFinding],
        ),
        (
            {"X-Frame-Options": "ALLOW-FROM https://deny.example.com", "X-Content-Type-Options": "nosniff"},
            [INVALID_XFRAME_OPTIONS],
            [ClickjackingFinding],
        ),
        (
            {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniffx"},
            [INVALID_XCONTENT_TYPE],
            [MimeTypeConfusionFinding],
        ),
        (
            {"X-Frame-Options": "DENY", "X-Content-Type-Options": "x-nosniff"},
            [INVALID_XCONTENT_TYPE],
            [MimeTypeConfusionFinding],
        ),
        (
            # Only the first X-Content-Type-Options value counts.
            {"X-Frame-Options": "DENY", "X-Content-Type-Options": "no, nosniff"},
            [INVALID_XCONTENT_TYPE],
            [MimeTypeConfusionFinding],
        ),
    ],
)
def test_x_headers_substring_lookalikes_rejected(
    module, headers, expected_infos, expected_classes
):
    req, resp = create_mock_objects(URL_HTTP, headers)
    vulns = list(module.analyze(req, resp))
    assert [v.info for v in vulns] == expected_infos
    assert [v.finding_class for v in vulns] == expected_classes


@pytest.mark.parametrize("xfo_headers", [[], [("X-Frame-Options", "ALLOW-FROM https://partner.example.com")]])
@pytest.mark.parametrize(
    "csp_headers",
    [
        ["default-src 'self'; frame-ancestors 'none'"],
        ["Frame-Ancestors 'SELF'"],
        ["frame-ancestors https://partner.example.com *.example.org"],
        # An empty source list matches nothing, like 'none'
        ["frame-ancestors"],
        # Policies are enforced separately, so one of them is enough
        ["default-src 'self'", "frame-ancestors 'none'"],
        ["frame-ancestors *", "frame-ancestors 'self'"],
    ],
)
def test_x_frame_options_not_needed_with_frame_ancestors(module, xfo_headers, csp_headers):
    """Browsers ignore X-Frame-Options when the CSP has frame-ancestors: the page is protected without it."""
    headers = [("X-Content-Type-Options", "nosniff"), *xfo_headers]
    headers += [("Content-Security-Policy", value) for value in csp_headers]
    req, resp = create_mock_objects(URL_HTTP, headers)
    assert not list(module.analyze(req, resp))


@pytest.mark.parametrize(
    "csp_headers,content",
    [
        # No frame-ancestors: it doesn't fall back to default-src
        ([("Content-Security-Policy", "default-src 'none'")], b""),
        # Any site can frame the page
        ([("Content-Security-Policy", "frame-ancestors *")], b""),
        ([("Content-Security-Policy", "frame-ancestors 'self' HTTPS:")], b""),
        ([("Content-Security-Policy", "frame-ancestors https://*")], b""),
        # Browsers keep the first occurrence of a directive
        ([("Content-Security-Policy", "frame-ancestors *; frame-ancestors 'none'")], b""),
        # Not enforced by browsers
        ([("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")], b""),
        ([("X-Content-Security-Policy", "frame-ancestors 'none'")], b""),
        ([], b'<meta http-equiv="Content-Security-Policy" content="frame-ancestors https://partner.example.com">'),
    ],
)
def test_x_frame_options_needed_without_effective_frame_ancestors(module, csp_headers, content):
    req = Request(URL_HTTP)
    headers = [("Content-Type", "text/html"), ("X-Content-Type-Options", "nosniff"), *csp_headers]
    resp = Response(url=URL_HTTP, response=httpx2.Response(200, headers=headers, content=content))
    vulns = list(module.analyze(req, resp))
    assert [v.info for v in vulns] == [XFRAME_OPTIONS_NOT_SET]
    assert [v.finding_class for v in vulns] == [ClickjackingFinding]


def test_page_protected_by_frame_ancestors_does_not_hide_another_one(module):
    """A missing header is reported once per host: a protected page must not use up that report."""
    protected = {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "frame-ancestors 'none'"}
    assert not list(module.analyze(*create_mock_objects(URL_HTTP + "/protected", protected)))

    vulns = list(module.analyze(*create_mock_objects(URL_HTTP + "/exposed", {"X-Content-Type-Options": "nosniff"})))
    assert [v.info for v in vulns] == [XFRAME_OPTIONS_NOT_SET]
    assert vulns[0].request.url == URL_HTTP + "/exposed"
