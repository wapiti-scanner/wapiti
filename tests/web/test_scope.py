from time import monotonic
import pytest

import httpx2
import respx2

from wapitiCore.net.crawler import Response
from wapitiCore.parsers.html_parser import Html
from wapitiCore.net import Request
from wapitiCore.net.scope import Scope, literal_translate, wildcard_translate
from wapitiCore.net.web import make_absolute, urlparse


@respx2.mock
def test_domain_scope():
    url = "http://perdu.com/"
    respx2.get(url).mock(return_value=httpx2.Response(200, text="Hello world!"))

    resp = httpx2.get(url)
    page = Html(Response(resp).content, url)
    assert page.is_external_to_domain("http://yolo.tld")
    assert page.is_external_to_domain("http://www.google.com/")
    assert page.is_external_to_domain("http://jesuisperdu.com/")
    assert not page.is_external_to_domain("http://perdu.com/robots.txt")
    assert not page.is_external_to_domain("http://www.perdu.com/blog/")
    assert not page.is_external_to_domain("https://perdu.com/blog/")
    assert not page.is_external_to_domain("http://perdu.com:80/blog/")
    assert page.is_external_to_domain("http://perdu.com.org/blog/")


@pytest.mark.asyncio
async def test_scopes():
    links = {
        "http://perdu.com/",
        "http://perdu.com/page.html",
        "http://perdu.com/subdir/subdirpage.html",
        "http://perdu.com/subdir/subdir2/subdirpage2.html",
        "http://sub.perdu.com/page.html",
        "https://perdu.com/secure.html",
        "http://perdu.com/subdir/page.html?k=v",
        "http://perdu.com/subdir/page.html",
        "http://lost.com/lost.html",
        "http://external.tld/external.html",
        "https://subdomain.perdu.com/",
        "http://subdomain.perdu.com/",
        "http://subdomain.perdu.com/page.html",
        "http://subdomain.perdu.com/subdir/subdirpage.html",
    }

    scope = Scope(Request("http://perdu.com/subdir/"), "folder")
    assert scope.filter(links) == {
        "http://perdu.com/subdir/subdirpage.html",
        "http://perdu.com/subdir/subdir2/subdirpage2.html",
        "http://perdu.com/subdir/page.html?k=v",
        "http://perdu.com/subdir/page.html",
    }

    scope = Scope(Request("http://perdu.com/subdir/page.html"), "page")
    assert scope.filter(links) == {
        "http://perdu.com/subdir/page.html?k=v",
        "http://perdu.com/subdir/page.html"
    }

    scope = Scope(Request("http://perdu.com/subdir/page.html?k=v"), "url")
    assert scope.filter(links) == {
        "http://perdu.com/subdir/page.html?k=v"
    }

    scope = Scope(Request("http://perdu.com/subdir/page.html?k=v"), "domain")
    assert scope.filter(links) == {
        "http://perdu.com/",
        "http://perdu.com/page.html",
        "http://perdu.com/subdir/subdirpage.html",
        "http://perdu.com/subdir/subdir2/subdirpage2.html",
        "http://sub.perdu.com/page.html",
        "https://perdu.com/secure.html",
        "http://perdu.com/subdir/page.html?k=v",
        "http://perdu.com/subdir/page.html",
        "http://subdomain.perdu.com/",
        "http://subdomain.perdu.com/page.html",
        "http://subdomain.perdu.com/subdir/subdirpage.html",
        "https://subdomain.perdu.com/"
    }

    scope = Scope(Request("http://subdomain.perdu.com/subdir/page.html?k=v"), "subdomain")
    assert scope.filter(links) == {
        "http://subdomain.perdu.com/",
        "http://subdomain.perdu.com/page.html",
        "http://subdomain.perdu.com/subdir/subdirpage.html",
        "https://subdomain.perdu.com/"
    }

    scope = Scope(Request("http://perdu.com/subdir/page.html?k=v"), "punk")
    assert scope.filter(links) == links


@pytest.mark.parametrize(
    "wildcard_expression, texts, results",
    [
        [
            "*way",
            ["thisistheway", "wayback machine", "away from here"],
            [True, False, False],
        ],
        [
            "this*",
            ["this is the way", "don't do this", "middle of this text"],
            [True, False, False],
        ],
        [
            "*days*",
            ["five days of tequilla", "back in the days", "days of the week"],
            [True, True, True],
        ],
        [
            "*machine*learning*",
            ["rage against the machine", "the machine is learning", "learning to use the machine"],
            [False, True, False],
        ]
    ],
    ids=[
        "ends with",
        "starts with",
        "middle of",
        "two words",
    ]
)
def test_wildcard_translate(wildcard_expression, texts, results):
    regex = wildcard_translate(wildcard_expression)
    for text, result in zip(texts, results):
        assert bool(regex.match(text)) is result


def test_check_host():
    base_request = Request("https://www.example.com/app/index.php")
    for scope_name in ("url", "page", "folder", "subdomain"):
        scope = Scope(base_request, scope_name)
        assert scope.check_host("www.example.com")
        assert scope.check_host("WWW.Example.com")
        assert not scope.check_host("api.example.com")
        assert not scope.check_host("example.org")

    scope = Scope(base_request, "domain")
    assert scope.check_host("www.example.com")
    assert scope.check_host("api.example.com")
    assert not scope.check_host("example.org")

    scope = Scope(base_request, "punk")
    assert scope.check_host("example.org")

    # No public suffix to rely on for IP addresses and internal names
    scope = Scope(Request("http://127.0.0.1:8000/"), "domain")
    assert scope.check_host("127.0.0.1")
    assert not scope.check_host("127.0.0.2")


IDNA_URL = "https://www.académie-française.fr/"
PUNYCODE_URL = "https://www.xn--acadmie-franaise-npb1a.fr/"


def test_internationalized_hostname_has_one_form():
    # httpx2 gives the URL of a response with A-labels while the pages and the user write the name with accents
    request = Request(IDNA_URL + "contact?a=b")
    assert request.hostname == "www.xn--acadmie-franaise-npb1a.fr"
    assert request.url == PUNYCODE_URL + "contact?a=b"
    assert str(httpx2.URL(IDNA_URL)) == PUNYCODE_URL

    # Both writings are the same request: the second one is not crawled again
    assert request == Request(PUNYCODE_URL + "contact?a=b")
    assert request == Request("https://WWW.ACADÉMIE-française.fr/contact?a=b")
    assert len({request, Request(PUNYCODE_URL + "contact?a=b")}) == 1

    # Nothing else of the URL changes, and an invalid name is left as it is
    assert Request("http://perdu.com/café?x=é").url == "http://perdu.com/café?x=%C3%A9"
    assert Request("http://a..é.fr/").hostname == "a..é.fr"


@pytest.mark.parametrize("scope_name", ["folder", "subdomain", "domain", "page", "url"])
def test_scope_with_internationalized_hostname(scope_name):
    for base_url in (IDNA_URL, PUNYCODE_URL):
        scope = Scope(Request(base_url), scope_name)
        for url in (IDNA_URL, PUNYCODE_URL):
            assert scope.check(url), (base_url, url)
            assert scope.check(Request(url)), (base_url, url)

        assert scope.check_host("www.académie-française.fr")
        assert scope.check_host("www.xn--acadmie-franaise-npb1a.fr")
        # The name without accents is another domain
        assert not scope.check("https://www.academie-francaise.fr/")
        assert not scope.check_host("www.academie-francaise.fr")

        if scope_name in ("folder", "subdomain", "domain"):
            assert scope.check(IDNA_URL + "les-immortels?nom=Valéry")
            assert scope.check(PUNYCODE_URL + "les-immortels")
            assert scope.filter({IDNA_URL + "a", PUNYCODE_URL + "b", "https://perdu.com/"}) == {
                IDNA_URL + "a", PUNYCODE_URL + "b"
            }


def test_literal_translate_does_not_interpret_wildcards():
    regex = literal_translate("http://perdu.com/logout*.php?a=1")
    assert regex.match("http://perdu.com/logout*.php?a=1")
    assert not regex.match("http://perdu.com/logout_now.php?a=1")
    assert not regex.match("http://perdu.com/logout*.php?a=1&b=2")
    assert not regex.match("http://perdu.com/logout*Xphp?a=1")


def test_literal_translate_is_not_slowed_down_by_wildcards():
    # As a wildcard pattern this URL takes more than ten seconds to be matched against the second one
    hostile_url = "http://perdu.com/logout" + "*aa" * 8 + "*z"
    regex = literal_translate(hostile_url)

    start = monotonic()
    assert not regex.match("http://perdu.com/logout" + "aa" * 30)
    assert regex.match(hostile_url)
    assert monotonic() - start < 1


@pytest.mark.parametrize(
    "url, netloc, hostname",
    [
        ("http://perdu.com:99999/x", "perdu.com:99999", "perdu.com"),
        ("http://perdu.com:abc/x", "perdu.com:abc", "perdu.com"),
        ("http://user:pw@perdu.com:80x/x", "user:pw@perdu.com:80x", "perdu.com"),
        ("http://[::1]:99999/x", "[::1]:99999", "::1"),
    ],
)
def test_urlparse_keeps_a_malformed_port(url, netloc, hostname):
    # A malformed port in a URL found on a target must not make parsing fail:
    # the hostname stays readable and the port is kept as written.
    parts = urlparse(url)
    assert parts.netloc == netloc
    assert parts.hostname == hostname
    # Such a URL cannot be requested, so it is dropped when made absolute
    assert make_absolute("http://perdu.com/", url) == ""
    # And checking it against a scope does not raise
    assert Scope(Request("http://perdu.com/"), "subdomain").check(url) is (hostname == "perdu.com")
    assert Scope(Request("http://perdu.com/"), "domain").check(url) is (hostname == "perdu.com")


@pytest.mark.parametrize(
    "base_url, url, expected",
    [
        # A base URL without a trailing slash is still a folder: the
        # prefix must end on a host/path segment boundary.
        ("http://perdu.com", "http://perdu.com/", True),
        ("http://perdu.com", "http://perdu.com/page.html", True),
        ("http://perdu.com", "http://perdu.com?k=v", True),
        ("http://perdu.com", "http://perdu.com.evil.com/x", False),
        ("http://perdu.com", "http://perdu.com@evil.com/x", False),
        ("http://perdu.com/subdir", "http://perdu.com/subdir", True),
        ("http://perdu.com/subdir", "http://perdu.com/subdir/", True),
        ("http://perdu.com/subdir", "http://perdu.com/subdir/page.html", True),
        ("http://perdu.com/subdir", "http://perdu.com/subdir?k=v", True),
        ("http://perdu.com/subdir", "http://perdu.com/subdir2/page.html", False),
        ("http://perdu.com/subdir", "http://perdu.com/subdir-evil/page.html", False),
        ("http://perdu.com/subdir/", "http://perdu.com/subdir/page.html", True),
        ("http://perdu.com/subdir/", "http://perdu.com/subdir2/page.html", False),
        # Fragment and path parameters end the segment too
        ("http://perdu.com/subdir", "http://perdu.com/subdir#top", True),
        ("http://perdu.com/subdir", "http://perdu.com/subdir;jsessionid=42", True),
        # A port is not a prefix of a longer port
        ("http://perdu.com:808", "http://perdu.com:808/page.html", True),
        ("http://perdu.com:808", "http://perdu.com:8080/page.html", False),
        # A base URL with a filename keeps its query strings and extra path, not its lookalikes
        ("http://perdu.com/app/index.php", "http://perdu.com/app/index.php?k=v", True),
        ("http://perdu.com/app/index.php", "http://perdu.com/app/index.php/extra", True),
        ("http://perdu.com/app/index.php", "http://perdu.com/app/index.php5", False),
        ("http://perdu.com/app/index.php", "http://perdu.com/app/other.php", False),
    ],
)
def test_folder_scope_prefix_ends_on_a_segment_boundary(base_url, url, expected):
    assert Scope(Request(base_url), "folder").check(url) is expected
    assert Scope(Request(base_url), "folder").check(Request(url)) is expected


def test_scope_ignores_the_default_port_and_the_case_of_the_host():
    # A raw string checked against the scope is not normalized the way a
    # Request is: the headless explorer passes the Location header as is,
    # so a redirect written with the default port or an upper-case host
    # must still match the (already normalized) base request.
    for base_url, url in [
        ("http://perdu.com:80/subdir/", "http://perdu.com/subdir/page.html"),
        ("http://perdu.com/subdir/", "http://perdu.com:80/subdir/page.html"),
        ("https://perdu.com:443/subdir/", "https://perdu.com/subdir/page.html"),
        ("https://perdu.com/subdir/", "https://perdu.com:443/subdir/page.html"),
        # The scheme and the hostname are case-insensitive, in a string as
        # in a Request
        ("http://perdu.com/subdir/", "HTTP://PERDU.COM/subdir/page.html"),
    ]:
        scope = Scope(Request(base_url), "folder")
        assert scope.check(url), (base_url, url)
        assert scope.check(Request(url)), (base_url, url)

    # A non-default port is another origin, and the segment boundary of the
    # folder prefix still applies once the default port is dropped from
    # the string being checked
    scope = Scope(Request("http://perdu.com:8080/subdir/"), "folder")
    assert not scope.check("http://perdu.com/subdir/page.html")
    assert scope.check("http://perdu.com:8080/subdir/page.html")
    scope = Scope(Request("http://perdu.com:80/subdir"), "folder")
    assert not scope.check("http://perdu.com/subdir2/page.html")
    assert not scope.check("http://perdu.com.evil.com/subdir/page.html")

    # The page and url scopes compare strings too
    scope = Scope(Request("http://perdu.com:80/subdir/page.html"), "page")
    assert scope.check("http://perdu.com/subdir/page.html?k=v")
    scope = Scope(Request("http://perdu.com:80/subdir/page.html?k=v"), "url")
    assert scope.check("http://perdu.com/subdir/page.html?k=v")
    assert not scope.check("http://perdu.com/subdir/page.html?k=other")


@pytest.mark.parametrize("scope", ["punk", "domain", "subdomain", "folder", "page", "url"])
@pytest.mark.parametrize("url", ["http://[bad]/x", "http://[::1/x"])
def test_scope_check_malformed_ipv6_host_is_out_of_scope(scope, url):
    # A malformed IPv6 host (as a target can send in a Location header)
    # must not raise: it is simply out of scope, for every scope.
    assert Scope(Request("http://perdu.com/"), scope).check(url) is False


@pytest.mark.parametrize("url", ["about:blank", "javascript:void(0)", "data:text/html,x"])
def test_domain_scope_url_without_a_domain_is_out_of_scope(url):
    assert Scope(Request("http://perdu.com/"), "domain").check(url) is False
