from typing import List

import httpx
import pytest
import respx

from wapitiCore.attack.modules.passive.mod_csp import (
    ModuleCsp,
    MSG_NO_CSP,
    MSG_CSP_MISSING,
    MSG_CSP_UNSAFE,
    MSG_CSP_UNKNOWN,
    MSG_CSP_META_IGNORED,
    csp_posture,
)
from wapitiCore.definitions.csp import CspFinding
from wapitiCore.language.vulnerability import MEDIUM_LEVEL, LOW_LEVEL
from wapitiCore.net import Response, Request
from wapitiCore.parsers.html_parser import Html
from wapitiCore.net.csp_utils import (
    csp_header_to_dict,
    check_policy_values,
    find_unknown_directives,
    find_unsafe_script_directives,
    has_strong_csp,
)

# pylint: disable=redefined-outer-name


def test_csp_parsing():
    csp_dict = csp_header_to_dict(
        "script-src 'self' 'unsafe-inline' data: http://*.fr ; object-src 'none' '';"
    )
    assert csp_dict.keys() == {"script-src", "object-src"}
    assert set(csp_dict["script-src"]) == {
        "'self'",
        "'unsafe-inline'",
        "data:",
        "http://*.fr",
    }
    assert set(csp_dict["object-src"]) == {"'none'", "''"}


def test_bad_csp_examples():
    # Some examples from https://www.slideshare.net/LukasWeichselbaum/breaking-bad-csp
    # May be useful too: https://www.netsparker.com/blog/web-security/negative-impact-incorrect-csp-implementations/

    # unsafe-inline script
    csp_dict = csp_header_to_dict(
        "script-src 'self' 'unsafe-inline'; object-src 'none';"
    )
    assert check_policy_values("script-src", csp_dict) == 0

    # URL schemes
    csp_dict = csp_header_to_dict("script-src 'self' https:; object-src 'none' ;")
    assert check_policy_values("script-src", csp_dict) == 0

    # wildcard
    csp_dict = csp_header_to_dict("script-src 'self' *; object-src 'none' ;")
    assert check_policy_values("script-src", csp_dict) == 0


def test_missing_csp_directive():
    csp_dict = csp_header_to_dict("script-src 'self'")
    assert check_policy_values("default-src", csp_dict) == -1


def test_no_fallback_directives_dont_use_default_src():
    # base-uri, frame-ancestors and form-action have no fallback to default-src:
    # they must be considered missing even when default-src is present.
    csp_dict = csp_header_to_dict("default-src 'self'")
    assert check_policy_values("base-uri", csp_dict) == -1
    assert check_policy_values("frame-ancestors", csp_dict) == -1
    assert check_policy_values("form-action", csp_dict) == -1
    # A fetch directive like object-src still falls back to default-src
    assert check_policy_values("object-src", csp_dict) == 0


def test_valueless_directives_are_kept():
    csp_dict = csp_header_to_dict("default-src 'none'; upgrade-insecure-requests")
    assert csp_dict["upgrade-insecure-requests"] == []


def test_directive_names_are_case_insensitive():
    csp_dict = csp_header_to_dict("Default-Src 'none'; Script-SRC 'self'")
    assert csp_dict.keys() == {"default-src", "script-src"}


def test_directive_name_can_be_followed_by_any_whitespace():
    # A tab (or several spaces) between the name and its values is still a valid directive
    csp_dict = csp_header_to_dict("script-src\t'self';object-src   'none'")
    assert csp_dict == {"script-src": ["'self'"], "object-src": ["'none'"]}


@pytest.mark.parametrize(
    "policy",
    [
        "\u00a0frame-ancestors 'none'",
        "frame-ancestors\u00a0'none'",
        "frame-ancestors 'none'\u00a0",
        "frame-ancestors 'none' \u00e9.com",
    ],
)
def test_directive_with_non_ascii_characters_is_ignored(policy):
    # Checked with Chromium, Firefox and WebKit: the page can be framed, only this directive is lost
    csp_dict = csp_header_to_dict(f"default-src 'self';{policy}; base-uri 'none'")
    assert csp_dict == {"default-src": ["'self'"], "base-uri": ["'none'"]}
    assert check_policy_values("frame-ancestors", csp_dict) == -1


def test_quotes_do_not_group_words():
    # Browsers only split on whitespace: * is a source of its own here...
    assert csp_header_to_dict("frame-ancestors ' * '") == {"frame-ancestors": ["'", "*", "'"]}
    csp_dict = csp_header_to_dict("script-src 'self' ' * '")
    assert check_policy_values("script-src", csp_dict) == 0

    # ... and is part of an invalid source, which matches nothing, there
    csp_dict = csp_header_to_dict("script-src 'self' *'x'")
    assert csp_dict == {"script-src": ["'self'", "*'x'"]}
    assert check_policy_values("script-src", csp_dict) == 1


@respx.mock
def test_no_break_space_in_header_is_reported():
    """A no-break space pasted in the configuration of the server disables the directive."""
    url = "http://perdu.com/"
    respx.get(url).mock(
        return_value=httpx.Response(
            200,
            headers=[
                (b"Content-Type", b"text/html"),
                (b"Content-Security-Policy", b"default-src 'none'; base-uri 'none';\xc2\xa0frame-ancestors 'none'"),
            ],
        )
    )
    response = Response(httpx.get(url))
    infos = [vulnerability.info for vulnerability in ModuleCsp().analyze(Request(url), response)]
    assert MSG_CSP_MISSING.format("frame-ancestors", url) in infos
    assert MSG_CSP_MISSING.format("base-uri", url) not in infos


@pytest.mark.parametrize(
    "policy,protected",
    [
        # Chromium and WebKit split on commas and run inline scripts, not Firefox
        ("script-src 'unsafe-inline', 'self'", False),
        ("script-src 'unsafe-inline',https://cdn.example.com", False),
        # Firefox sees a single policy and accepts any host, Chromium and WebKit only see 'self'
        ("script-src 'self', *", False),
        # Inline scripts are blocked by the three browsers
        ("script-src 'self', 'unsafe-inline', https://cdn.example.com", True),
        ("script-src 'self', object-src 'none'", True),
        ("script-src 'self'", True),
    ],
)
def test_comma_in_meta_policy(policy, protected):
    url = "http://perdu.com/"
    content = f'<html><head><meta http-equiv="Content-Security-Policy" content="{policy}"></head></html>'
    response = Response(httpx.Response(200, headers={"Content-Type": "text/html"}, text=content), url)
    infos = [vulnerability.info for vulnerability in ModuleCsp().analyze(Request(url), response)]
    assert (MSG_CSP_UNSAFE.format("script-src", url) not in infos) is protected
    assert not [info for info in infos if "unknown" in info]
    assert has_strong_csp(response, Html(content, url)) is protected


def test_first_occurrence_of_a_duplicated_directive_wins():
    # Browsers ignore the following occurrences: the effective policy here allows inline scripts
    csp_dict = csp_header_to_dict("script-src 'unsafe-inline'; script-src 'none'")
    assert csp_dict["script-src"] == ["'unsafe-inline'"]
    assert check_policy_values("script-src", csp_dict) == 0


def test_unquoted_keywords_are_not_keywords():
    # Without quotes, `self` and `none` are hosts named "self" and "none", not the keywords
    csp_dict = csp_header_to_dict("base-uri self; object-src none; frame-ancestors 'self'")
    assert check_policy_values("base-uri", csp_dict) == 0
    assert check_policy_values("object-src", csp_dict) == 0
    assert check_policy_values("frame-ancestors", csp_dict) == 1

    # ... and an unquoted unsafe-inline does not allow inline scripts
    csp_dict = csp_header_to_dict("script-src unsafe-inline")
    assert check_policy_values("script-src", csp_dict) == 1


def test_keywords_are_case_insensitive():
    csp_dict = csp_header_to_dict("script-src 'Unsafe-Inline'; object-src 'NONE'")
    assert check_policy_values("script-src", csp_dict) == 0
    assert check_policy_values("object-src", csp_dict) == 1


@pytest.mark.parametrize(
    "policy_name,policy,expected",
    [
        # A source list is a union: a broad source next to a safe value still
        # allows every origin it matches, so the safe value does not rescue it
        ("frame-ancestors", "frame-ancestors 'self' *", 0),
        ("base-uri", "base-uri 'self' https:", 0),
        ("form-action", "form-action 'self' http:", 0),
        ("object-src", "object-src 'none' *", 0),
        ("object-src", "object-src 'none' data:", 0),
        # Browsers ignore 'none' when other values are present: what remains
        # is what the directive really allows
        ("object-src", "object-src 'none' https://example.com", 0),
        ("frame-ancestors", "frame-ancestors 'none' https://example.com", 0),
        ("base-uri", "base-uri 'none' https://example.com", 0),
        ("form-action", "form-action 'none' https://example.com", 0),
        ("object-src", "object-src 'none' 'self'", 0),
        # ... which can still be safe when what remains is 'self', and
        # keywords that mean nothing in these directives change nothing
        ("frame-ancestors", "frame-ancestors 'none' 'self'", 1),
        ("frame-ancestors", "frame-ancestors 'self' 'unsafe-inline'", 1),
        ("object-src", "object-src 'none' ''", 1),
        ("object-src", "object-src 'none'", 1),
        # A repeated 'none' still blocks everything
        ("object-src", "object-src 'none' 'none'", 1),
        # Wildcard host sources are as broad as "*" and "https:"
        ("frame-ancestors", "frame-ancestors 'self' https://*", 0),
        ("frame-ancestors", "frame-ancestors 'self' *:*", 0),
        ("base-uri", "base-uri 'self' */", 0),
        ("form-action", "form-action 'self' https://*/pay?x", 0),
        ("form-action", "form-action 'self' ws:", 0),
        ("form-action", "form-action 'self' WSS://*", 0),
        ("base-uri", "base-uri 'self'", 1),
    ],
)
def test_safe_value_does_not_cancel_a_broad_source(policy_name, policy, expected):
    csp_dict = csp_header_to_dict(policy)
    assert check_policy_values(policy_name, csp_dict) == expected


@pytest.mark.parametrize(
    "source, broad",
    [
        # Each of these lets a page load a script from another website in at least one browser
        # (checked with Chromium, Firefox and WebKit). All of them:
        ("*", True), ("http:", True), ("https:", True), ("http://*", True), ("https://*", True), ("HTTPS://*", True),
        ("*:*", True), ("*:443", True), ("https://*:443", True),
        # Chromium accepts a path after a wildcard
        ("*/x.js", True), ("https://*/x.js", True), ("*/", True),
        ("https://*/x.js?a", True), ("*/x.js#f", True),
        # WebKit matches http: and https: URLs with ws:, and https: ones with wss:, as the specification says
        ("ws:", True), ("wss:", True), ("ws://*", True), ("wss://*", True),
        # Sources limited to some hosts
        ("'self'", False), ("*.example.com", False), ("https://*.example.com:*", False),
        ("https://example.com/", False), ("wss://ws.example.com", False), ("example.com:*", False),
        # Not a source allowing scripts of other websites
        ("blob:", False), ("'none'", False),
        # Malformed: browsers ignore them
        ("https:/", False), ("https://", False), ("//*", False), ("*:foo", False), ("*?a", False), ("*.*", False),
    ],
)
def test_broad_sources(source, broad):
    for directive in ("default-src", "script-src", "script-src-elem"):
        csp_dict = csp_header_to_dict(f"{directive} 'self' {source}")
        assert find_unsafe_script_directives(csp_dict) == (
            [] if not broad else ["script-src-elem" if directive == "script-src-elem" else "script-src"]
        )
    assert check_policy_values("default-src", csp_header_to_dict(f"default-src 'self' {source}")) == (0 if broad else 1)

    # 'strict-dynamic' disables them for scripts, and script-src-attr reads no host at all
    assert find_unsafe_script_directives(
        csp_header_to_dict(f"script-src 'nonce-abc' 'strict-dynamic' {source}; script-src-attr {source}")
    ) == []


def test_orphan_value_is_not_treated_as_directive():
    # A value left orphan by a misplaced semicolon must not become a directive
    csp_dict = csp_header_to_dict("script-src 'self'; 'unsafe-eval'")
    assert csp_dict.keys() == {"script-src"}


def test_script_src_elem_and_attr_override_script_src():
    # script-src-elem governs <script> elements and script-src-attr inline event
    # handlers: a safe script-src does not make the policy safe when either of
    # them re-allows what script-src forbids.
    csp_dict = csp_header_to_dict("script-src 'self'; script-src-elem *")
    assert check_policy_values("script-src", csp_dict) == 0

    csp_dict = csp_header_to_dict("default-src 'self'; script-src-attr 'unsafe-inline'")
    assert check_policy_values("script-src", csp_dict) == 0

    # Safe overrides keep a safe verdict, and values that mean nothing in the
    # overriding directive ('unsafe-eval' in script-src-elem, a scheme in
    # script-src-attr) do not turn it unsafe.
    csp_dict = csp_header_to_dict(
        "script-src 'self'; script-src-elem 'self' 'unsafe-eval'; script-src-attr https:"
    )
    assert check_policy_values("script-src", csp_dict) == 1


@pytest.mark.parametrize(
    "policy,expected",
    [
        # Browsers ignore 'unsafe-inline' next to a nonce or a hash, whatever the directive
        ("script-src 'nonce-abc' 'unsafe-inline'", []),
        ("script-src 'SHA256-q83vEjRWeJA=' 'Unsafe-Inline'", []),
        ("default-src 'nonce-abc' 'unsafe-inline'", []),
        ("script-src 'self'; script-src-elem 'nonce-abc' 'unsafe-inline'", []),
        ("script-src 'self'; script-src-attr 'unsafe-inline' 'sha256-abc='", []),
        # ... but not the scheme and host sources, nor 'unsafe-eval'
        ("script-src 'nonce-abc' 'unsafe-inline' https:", ["script-src"]),
        ("script-src 'nonce-abc' 'unsafe-eval'", ["script-src"]),
        # 'strict-dynamic' disables them too, except 'unsafe-eval'
        ("script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https: http: *", []),
        ("script-src 'self'; script-src-elem 'strict-dynamic' 'unsafe-inline' data:", []),
        ("script-src 'nonce-abc' 'strict-dynamic' 'unsafe-eval'", ["script-src"]),
        # Malformed nonces and hashes, or unquoted keywords, have no effect
        ("script-src 'nonce-' 'unsafe-inline'", ["script-src"]),
        ("script-src 'nonce-{{ nonce }}' 'unsafe-inline'", ["script-src"]),
        ("script-src nonce-abc 'unsafe-inline'", ["script-src"]),
        ("script-src 'md5-abc' 'unsafe-inline'", ["script-src"]),
        ("script-src strict-dynamic https:", ["script-src"]),
        # A nonce only acts on its own directive
        ("script-src 'nonce-abc'; script-src-attr 'unsafe-inline'", ["script-src-attr"]),
        ("script-src 'unsafe-inline'; script-src-elem *", ["script-src", "script-src-elem"]),
    ],
)
def test_find_unsafe_script_directives(policy, expected):
    csp_dict = csp_header_to_dict(policy)
    assert find_unsafe_script_directives(csp_dict) == expected
    assert check_policy_values("script-src", csp_dict) == (0 if expected else 1)


def test_default_src_values_ignored_by_browsers():
    # A nonce disables 'unsafe-inline' for the scripts and the styles
    csp_dict = csp_header_to_dict("default-src 'nonce-abc' 'unsafe-inline'")
    assert check_policy_values("default-src", csp_dict) == 1

    # 'strict-dynamic' only concerns scripts: https: still applies to the other resources
    csp_dict = csp_header_to_dict("default-src 'nonce-abc' 'strict-dynamic' https:")
    assert check_policy_values("default-src", csp_dict) == 0
    assert check_policy_values("script-src", csp_dict) == 1


@pytest.mark.parametrize(
    "policy,expected",
    [
        ("script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:", True),
        ("script-src 'nonce-abc'; script-src-attr 'unsafe-inline'", False),
    ],
)
def test_has_strong_csp(policy, expected):
    _, response = create_mock_objects("http://example.com", response_headers={"Content-Security-Policy": policy})
    assert has_strong_csp(response, Html("", "http://example.com")) is expected


@pytest.mark.parametrize("legacy_header", ["X-Content-Security-Policy", "X-WebKit-CSP"])
@pytest.mark.parametrize(
    "headers,expected",
    [
        # Browsers ignore the legacy headers, whether they are alone or not
        ({}, False),
        ({"Content-Security-Policy": "script-src 'unsafe-inline'"}, False),
        ({"Content-Security-Policy": "script-src 'self'"}, True),
    ],
)
def test_has_strong_csp_ignores_legacy_headers(headers, expected, legacy_header):
    legacy_value = "script-src *" if expected else "script-src 'self'"
    _, response = create_mock_objects(
        "http://example.com", response_headers={legacy_header: legacy_value, **headers}
    )
    assert has_strong_csp(response, Html("", "http://example.com")) is expected


@pytest.mark.parametrize(
    "http_equiv,in_body,expected",
    [
        ("Content-Security-Policy", False, True),
        ("X-Content-Security-Policy", False, False),
        ("X-WebKit-CSP", False, False),
        ("Content-Security-Policy", True, False),
    ],
)
def test_has_strong_csp_only_reads_enforced_meta_tags(http_equiv, in_body, expected):
    html = _html_with_meta(http_equiv, "script-src 'self'", in_body=in_body)
    _, response = create_mock_objects("http://example.com")
    assert has_strong_csp(response, Html(html, "http://example.com")) is expected


def test_find_unknown_directives():
    csp_dict = csp_header_to_dict("default-src 'none'; foobar-src 'self'; script-scr 'self'")
    assert set(find_unknown_directives(csp_dict)) == {"foobar-src", "script-scr"}

    csp_dict = csp_header_to_dict("default-src 'none'; frame-ancestors 'self'; upgrade-insecure-requests")
    assert find_unknown_directives(csp_dict) == []


@pytest.fixture
def module():
    """Fixture that provides a fresh instance of the module for each test."""
    return ModuleCsp()


def create_mock_objects(
    url: str,
    method: str = "GET",
    get_params: List[List[str]] = None,
    post_params: List[List[str]] = None,
    request_headers: dict = None,
    response_status: int = 200,
    response_headers: dict = None,
    response_content: str = "",
):
    """Helper to create realistic Request and Response objects."""
    if request_headers is None:
        request_headers = {}
    if get_params is None:
        get_params = []
    if post_params is None:
        post_params = []
    if response_headers is None:
        response_headers = {}

    request = Request(
        path=url,
        method=method,
        get_params=get_params,
        post_params=post_params,
        headers=request_headers,
    )

    response_obj = httpx.Response(
        status_code=response_status,
        headers=response_headers,
        content=response_content.encode("utf-8"),
    )
    response = Response(url=url, response=response_obj)

    return request, response


def get_all_vulnerabilities(module, request, response):
    """Helper to get all vulnerabilities from the generator."""
    return list(module.analyze(request, response))


@pytest.mark.parametrize(
    "headers,expected_msgs,expected_severities",
    [
        # Content-Type is missing so CSP headers are ignored
        ({}, [], []),
        # Content-Type is not text/html => ignored
        ({"Content-Type": "application/json"}, [], []),
        # Content-Type is OK but CSP is not declared
        (
            {"Content-Type": "text/html"},
            [MSG_NO_CSP.format("http://example.com")],
            [LOW_LEVEL],
        ),
        # CSP declared with default-src only: object-src falls back to it (unsafe), while base-uri,
        # frame-ancestors and form-action have no fallback and are therefore missing.
        (
            {
                "Content-Type": "text/html",
                "Content-Security-Policy": "default-src 'self'",
            },
            [
                MSG_CSP_UNSAFE.format("object-src", "http://example.com"),
                MSG_CSP_MISSING.format("base-uri", "http://example.com"),
                MSG_CSP_MISSING.format("frame-ancestors", "http://example.com"),
                MSG_CSP_MISSING.format("form-action", "http://example.com"),
            ],
            [MEDIUM_LEVEL, MEDIUM_LEVEL, MEDIUM_LEVEL, LOW_LEVEL],
        ),
        # CSP declared but script-src contains unsafe-inline. Also as default-src is missing, there are no fallback
        (
            {
                "Content-Type": "text/html",
                "Content-Security-Policy": "script-src 'unsafe-inline'",
            },
            [
                MSG_CSP_MISSING.format("default-src", "http://example.com"),
                MSG_CSP_UNSAFE.format("script-src", "http://example.com"),
                MSG_CSP_MISSING.format("object-src", "http://example.com"),
                MSG_CSP_MISSING.format("base-uri", "http://example.com"),
                MSG_CSP_MISSING.format("frame-ancestors", "http://example.com"),
                MSG_CSP_MISSING.format("form-action", "http://example.com"),
            ],
            [LOW_LEVEL, MEDIUM_LEVEL, MEDIUM_LEVEL, MEDIUM_LEVEL, MEDIUM_LEVEL, LOW_LEVEL],
        ),
        # CSP declares an unknown/misspelled directive
        (
            {
                "Content-Type": "text/html",
                "Content-Security-Policy": (
                    "default-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
                    "form-action 'self'; foobar-src 'self'"
                ),
            },
            [MSG_CSP_UNKNOWN.format("foobar-src", "http://example.com")],
            [LOW_LEVEL],
        ),
        # CSP is well-made
        (
            {
                "Content-Type": "text/html",
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; object-src 'none'; "
                    "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
                ),
            },
            [],
            [],
        ),
    ],
)
def test_module_csp_analyze(module, headers, expected_msgs, expected_severities):
    request, response = create_mock_objects(
        "http://example.com", response_headers=headers
    )

    vulns = list(module.analyze(request, response))

    assert len(vulns) == len(expected_msgs)

    for vuln, expected_msg, expected_sev in zip(
        vulns, expected_msgs, expected_severities
    ):
        assert vuln.finding_class == CspFinding
        assert vuln.info == expected_msg
        assert vuln.severity == expected_sev


@pytest.mark.parametrize(
    "script_policy,expected_directives",
    [
        ("script-src-attr 'unsafe-inline'", ["script-src-attr"]),
        ("script-src 'self'; script-src-elem *", ["script-src-elem"]),
        ("script-src *; script-src-attr 'unsafe-inline'", ["script-src", "script-src-attr"]),
        ("script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https:", []),
    ],
)
def test_module_csp_names_the_script_directive_at_fault(module, script_policy, expected_directives):
    policy = (
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; "
        + script_policy
    )
    vulns = _analyze_html(module, "", {"Content-Type": "text/html", "Content-Security-Policy": policy})
    assert [vuln.info for vuln in vulns] == [
        MSG_CSP_UNSAFE.format(directive, "http://example.com") for directive in expected_directives
    ]
    assert all(vuln.severity == MEDIUM_LEVEL for vuln in vulns)


def test_module_csp_nonce_policy_does_not_hide_the_unsafe_one(module):
    # Both policies share the same posture (nonces are removed from it), only the second one is unsafe
    for policy, unsafe in (("script-src 'nonce-abc' 'unsafe-inline'", False), ("script-src 'unsafe-inline'", True)):
        vulns = _analyze_html(module, "", {"Content-Type": "text/html", "Content-Security-Policy": policy})
        assert (MSG_CSP_UNSAFE.format("script-src", "http://example.com") in [v.info for v in vulns]) is unsafe


def test_csp_posture_neutralizes_nonces_and_ordering():
    """Nonces/hashes and directive ordering must not change the posture."""
    a = csp_posture("script-src 'self' 'nonce-abc123'; object-src 'none'")
    b = csp_posture("object-src 'none'; script-src 'nonce-XYZ789' 'self'")
    assert a == b  # per-request nonce + directive ordering neutralized
    # A genuinely different policy is a different posture.
    assert csp_posture("script-src 'self' 'unsafe-inline'; object-src 'none'") != a


def test_module_csp_same_posture_deduplicated_across_pages(module):
    """Same weak CSP (modulo nonce) on two URLs of the same host -> reported once."""
    headers1 = {"Content-Type": "text/html",
                "Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'nonce-aaa'"}
    headers2 = {"Content-Type": "text/html",
                "Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'nonce-bbb'"}
    req1, resp1 = create_mock_objects("http://example.com/a", response_headers=headers1)
    req2, resp2 = create_mock_objects("http://example.com/b", response_headers=headers2)

    assert list(module.analyze(req1, resp1))          # first page reports
    assert not list(module.analyze(req2, resp2))       # identical posture -> deduplicated


def test_module_csp_distinct_posture_reported_across_pages(module):
    """Two genuinely different CSPs on the same host -> each posture surfaces (fixes #617)."""
    headers1 = {"Content-Type": "text/html",
                "Content-Security-Policy": "script-src 'self' 'unsafe-inline'"}
    headers2 = {"Content-Type": "text/html",
                "Content-Security-Policy": "script-src 'self' *"}
    req1, resp1 = create_mock_objects("http://example.com/a", response_headers=headers1)
    req2, resp2 = create_mock_objects("http://example.com/b", response_headers=headers2)

    assert list(module.analyze(req1, resp1))
    assert list(module.analyze(req2, resp2))           # different posture -> reported again


# Two different policies built from the same tokens, attached to different directives:
# a global token multiset cannot tell them apart.
POLICY_SCRIPT_UNSAFE = "script-src 'self' 'unsafe-inline'; object-src 'none'"
POLICY_OBJECT_UNSAFE = "script-src 'none'; object-src 'self' 'unsafe-inline'"


def _global_tokens(policy: str) -> list:
    return sorted(policy.replace(";", " ; ").split())


def test_colliding_policies_share_a_global_token_multiset():
    """Fixture sanity check for the assertions below."""
    assert _global_tokens(POLICY_SCRIPT_UNSAFE) == _global_tokens(POLICY_OBJECT_UNSAFE)


def test_csp_posture_keeps_values_attached_to_their_directive():
    assert csp_posture(POLICY_SCRIPT_UNSAFE) != csp_posture(POLICY_OBJECT_UNSAFE)
    # Ordering inside a directive and ordering of the directives stay neutralized.
    assert csp_posture(POLICY_SCRIPT_UNSAFE) == csp_posture(
        "object-src 'none'; script-src 'unsafe-inline' 'self'"
    )


def test_csp_posture_preserves_token_boundaries():
    # A quoted value is a single token for the parser, so these two source lists differ
    # even though they contain the same characters.
    single_token = csp_posture("script-src 'data: unsafe-inline'; object-src 'none'")
    two_tokens = csp_posture("script-src data: unsafe-inline; object-src 'none'")
    assert single_token != two_tokens


def test_csp_posture_neutralizes_nonces_hashes_and_casing():
    assert csp_posture(
        "Script-Src 'self' 'nonce-aaa' 'sha256-bbb'; Object-Src 'none'"
    ) == csp_posture("object-src 'none'; script-src 'nonce-zzz' 'self'")


def test_csp_posture_tells_keywords_from_hosts_and_ignores_whitespace_style():
    assert csp_posture("script-src 'self'") != csp_posture("script-src self")
    assert csp_posture("script-src\t'self'") == csp_posture("script-src 'self'")


def test_csp_posture_of_a_missing_header_is_stable():
    assert csp_posture("") == csp_posture("  ;  ")
    assert csp_posture("") != csp_posture("script-src 'self'")


def test_module_csp_reports_distinct_policies_that_share_tokens(module):
    """A reused module must not treat two different policies as already reported."""
    request_a, response_a = create_mock_objects(
        "http://example.com/a",
        response_headers={
            "Content-Type": "text/html",
            "Content-Security-Policy": POLICY_SCRIPT_UNSAFE,
        },
    )
    request_b, response_b = create_mock_objects(
        "http://example.com/b",
        response_headers={
            "Content-Type": "text/html",
            "Content-Security-Policy": POLICY_OBJECT_UNSAFE,
        },
    )

    first = [vuln.info for vuln in module.analyze(request_a, response_a)]
    assert MSG_CSP_UNSAFE.format("script-src", "http://example.com/a") in first
    assert not [info for info in first if "object-src" in info]

    second = [vuln.info for vuln in module.analyze(request_b, response_b)]
    # The unsafe directive moved from script-src to object-src: the script-src warning is
    # gone and the object-src one is new, on top of the shared missing directives.
    assert MSG_CSP_UNSAFE.format("object-src", "http://example.com/b") in second
    assert not [info for info in second if "script-src" in info]
    assert len(second) == 5

    # An equivalent variant of an already reported policy stays deduplicated.
    request_c, response_c = create_mock_objects(
        "http://example.com/c",
        response_headers={
            "Content-Type": "text/html",
            "Content-Security-Policy": (
                "object-src 'none'; script-src 'nonce-x' 'unsafe-inline' 'self'"
            ),
        },
    )
    assert list(module.analyze(request_c, response_c)) == []


GOOD_POLICY_WITHOUT_FRAME_ANCESTORS = (
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
)


def _html_with_meta(http_equiv: str, policy: str, in_body: bool = False) -> str:
    meta = f'<meta http-equiv="{http_equiv}" content="{policy}">'
    if in_body:
        return f"<html><head><title>t</title></head><body>{meta}<p>hello</p></body></html>"
    return f"<html><head>{meta}<title>t</title></head><body><p>hello</p></body></html>"


def _analyze_html(module, html: str, headers: dict = None):
    request, response = create_mock_objects(
        "http://example.com",
        response_headers=headers or {"Content-Type": "text/html"},
        response_content=html,
    )
    return list(module.analyze(request, response))


def test_module_csp_reads_policy_from_meta_tag(module):
    html = _html_with_meta("Content-Security-Policy", GOOD_POLICY_WITHOUT_FRAME_ANCESTORS)
    vulns = _analyze_html(module, html)
    # Only frame-ancestors is reported: it cannot be enforced from a <meta> tag
    assert [vuln.info for vuln in vulns] == [MSG_CSP_META_IGNORED.format("frame-ancestors", "http://example.com")]
    assert vulns[0].severity == MEDIUM_LEVEL


def test_module_csp_meta_tag_ignores_frame_ancestors(module):
    # Browsers ignore frame-ancestors in a <meta> tag: the page is still frameable
    html = _html_with_meta(
        "content-security-policy",
        GOOD_POLICY_WITHOUT_FRAME_ANCESTORS + "; frame-ancestors 'none'",
    )
    vulns = _analyze_html(module, html)
    assert [vuln.info for vuln in vulns] == [MSG_CSP_META_IGNORED.format("frame-ancestors", "http://example.com")]


def test_module_csp_meta_tag_weak_policy(module):
    html = _html_with_meta("Content-Security-Policy", "script-src 'unsafe-inline'")
    infos = [vuln.info for vuln in _analyze_html(module, html)]
    assert MSG_CSP_UNSAFE.format("script-src", "http://example.com") in infos
    assert MSG_NO_CSP.format("http://example.com") not in infos


@pytest.mark.parametrize(
    "http_equiv,in_body",
    [
        # Report-Only cannot be delivered through a <meta> tag
        ("Content-Security-Policy-Report-Only", False),
        # Prefixed legacy names are not honored in a <meta> tag
        ("X-Content-Security-Policy", False),
        # A CSP <meta> tag outside of the <head> is ignored
        ("Content-Security-Policy", True),
    ],
)
def test_module_csp_unenforced_meta_tags(module, http_equiv, in_body):
    html = _html_with_meta(http_equiv, GOOD_POLICY_WITHOUT_FRAME_ANCESTORS, in_body=in_body)
    vulns = _analyze_html(module, html)
    assert [vuln.info for vuln in vulns] == [MSG_NO_CSP.format("http://example.com")]


def test_module_csp_header_takes_precedence_over_meta_tag(module):
    html = _html_with_meta("Content-Security-Policy", "script-src 'unsafe-inline'")
    headers = {
        "Content-Type": "text/html",
        "Content-Security-Policy": GOOD_POLICY_WITHOUT_FRAME_ANCESTORS + "; frame-ancestors 'none'",
    }
    assert not _analyze_html(module, html, headers)


def test_module_csp_meta_and_header_postures_are_distinct(module):
    policy = GOOD_POLICY_WITHOUT_FRAME_ANCESTORS + "; frame-ancestors 'none'"
    headers = {"Content-Type": "text/html", "Content-Security-Policy": policy}
    assert not _analyze_html(module, "<html></html>", headers)
    # The same policy in a <meta> tag does not protect against framing
    assert _analyze_html(module, _html_with_meta("Content-Security-Policy", policy))


STRICT_POLICY = "default-src 'self'; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'"


def _response_with_policies(*policies: str) -> Response:
    return Response(
        httpx.Response(
            200,
            headers=[("Content-Type", "text/html")] + [("Content-Security-Policy", policy) for policy in policies],
            content=b"<html></html>",
        ),
        "http://example.com/",
    )


def _messages(module, *policies: str) -> List[str]:
    request = Request("http://example.com/")
    findings = get_all_vulnerabilities(module, request, _response_with_policies(*policies))
    return [finding.info.removesuffix(" for URL: http://example.com/") for finding in findings]


@pytest.mark.parametrize(
    "other_policies",
    [
        ["upgrade-insecure-requests"],
        ["upgrade-insecure-requests", "block-all-mixed-content"],
        [""],
        # Whatever another policy allows, the strict one still blocks it
        ["object-src *; base-uri *; form-action *; frame-ancestors *"],
        ["script-src 'unsafe-inline' *"],
        ["script-src-elem *"],
        ["default-src * 'unsafe-inline' 'unsafe-eval'"],
        # A comma can't be used in a value
        ["report-uri /a,b"],
    ],
)
def test_strict_policy_is_not_weakened_by_other_headers(other_policies):
    for policies in ([STRICT_POLICY, *other_policies], [*other_policies, STRICT_POLICY]):
        messages = _messages(ModuleCsp(), *policies)
        # "b" is read as a directive by browsers too
        assert messages in ([], ['CSP directive "b" is unknown or misspelled']), policies
        assert has_strong_csp(_response_with_policies(*policies), Html("", "http://example.com/")), policies


def test_policies_of_several_headers_complete_each_other(module):
    assert _messages(
        module, "frame-ancestors 'none'; base-uri 'none'", "default-src 'self'; form-action 'self'; object-src 'none'"
    ) == []


def test_weakness_shared_by_every_policy_is_reported(module):
    policies = [
        STRICT_POLICY.replace("default-src 'self'", "default-src 'self'; script-src 'unsafe-inline'"),
        "script-src-elem *; object-src *",
    ]
    assert _messages(module, *policies) == [
        'CSP "script-src" value is not safe', 'CSP "script-src-elem" value is not safe'
    ]
    assert not has_strong_csp(_response_with_policies(*policies), Html("", "http://example.com/"))


def test_unknown_directive_of_a_second_header_is_reported_once(module):
    assert _messages(module, STRICT_POLICY, "scrpt-src 'self'", "scrpt-src 'none'") == [
        'CSP directive "scrpt-src" is unknown or misspelled'
    ]


def test_header_without_any_policy_is_reported_as_missing_directives(module):
    assert 'CSP attribute "script-src" is missing' in _messages(module, ",")


def test_csp_posture_of_several_policies():
    assert csp_posture("object-src 'none', img-src *") == csp_posture("img-src *,object-src 'none'")
    # Two policies are not the same thing as a single one with their directives
    assert csp_posture("object-src 'none', img-src *") != csp_posture("object-src 'none'; img-src *")


def test_meta_tag_holds_a_single_policy(module):
    """HTML reads the tag as a single policy: here * is a value of default-src, not of another policy"""
    html = _html_with_meta("Content-Security-Policy", "default-src 'self', script-src *")
    messages = [finding.info for finding in _analyze_html(module, html)]
    assert 'CSP "default-src" value is not safe for URL: http://example.com' in messages
    assert 'CSP "script-src" value is not safe for URL: http://example.com' in messages


def test_csp_posture_of_a_meta_tag_is_not_split():
    first, second = "default-src 'self', script-src *", "script-src *, default-src 'self'"
    assert csp_posture(first) == csp_posture(second)
    assert csp_posture(first, from_meta=True) != csp_posture(second, from_meta=True)
    assert csp_posture(STRICT_POLICY, from_meta=True) == csp_posture(STRICT_POLICY)


def test_directive_missing_from_one_policy_and_unsafe_in_the_other_is_unsafe():
    policy = STRICT_POLICY.replace("frame-ancestors 'none'", "frame-ancestors *")
    for policies in ([policy, "upgrade-insecure-requests"], ["upgrade-insecure-requests", policy]):
        assert _messages(ModuleCsp(), *policies) == ['CSP "frame-ancestors" value is not safe']


def test_broad_source_next_to_safe_value_is_reported_from_response():
    # End to end: the broad source in the header is what gets reported,
    # the 'self' next to it does not make the directive safe
    policy = STRICT_POLICY.replace("frame-ancestors 'none'", "frame-ancestors 'self' *")
    assert _messages(ModuleCsp(), policy) == ['CSP "frame-ancestors" value is not safe']


def test_strict_second_header_makes_broad_source_safe():
    # Policies from several headers intersect: a strict frame-ancestors in
    # the second header blocks what the broad first one would allow
    policy = STRICT_POLICY.replace("frame-ancestors 'none'", "frame-ancestors 'self' *")
    assert _messages(ModuleCsp(), policy, "frame-ancestors 'none'") == []


def test_broad_source_next_to_safe_value_in_meta_tag(module):
    policy = GOOD_POLICY_WITHOUT_FRAME_ANCESTORS.replace("base-uri 'self'", "base-uri 'self' https:")
    html = _html_with_meta("Content-Security-Policy", policy)
    messages = [finding.info for finding in _analyze_html(module, html)]
    assert MSG_CSP_UNSAFE.format("base-uri", "http://example.com") in messages
