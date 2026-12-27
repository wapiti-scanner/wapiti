import subprocess
from subprocess import Popen, run
import os
import sys
from time import sleep
from collections import deque
from tempfile import NamedTemporaryFile
from asyncio import Event

import pytest
import respx2
import httpx2

from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.explorer import Explorer, filter_query_string
from wapitiCore.net.intercepting_explorer import extract_requests
from wapitiCore.net import Request
from wapitiCore.net.scope import Scope
from wapitiCore.parsers.html_parser import Html

# pylint: disable=protected-access


def php_version_id() -> int:
    """Version of the PHP binary as an integer (80400 for 8.4.0), 0 if it can't be found"""
    try:
        result = run(["php", "-r", "echo PHP_VERSION_ID;"], capture_output=True, text=True, check=True, timeout=10)
        return int(result.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0


@pytest.fixture(autouse=True)
def run_around_tests():
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    test_directory = os.path.join(base_dir, "..", "tests/data/explorer/")

    proc = Popen(["php", "-S", "127.0.0.1:65080", "-a", "-t", test_directory])  # pylint: disable=consider-using-with
    sleep(.5)
    yield
    proc.terminate()


@pytest.mark.asyncio
async def test_qs_limit():
    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:65080/"))
    scope = Scope(Request("http://127.0.0.1:65080/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())
    start_urls = deque([Request("http://127.0.0.1:65080/")])
    excluded_urls = []
    # We should have root url, huge form page, target and target with POST method
    assert len([__ async for __ in explorer.async_explore(start_urls, excluded_urls)]) == 4

    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:65080/"))
    explorer = Explorer(crawler_configuration, scope, Event())
    # Exclude huge POST form with limit of parameters
    explorer.qs_limit = 500
    start_urls = deque([Request("http://127.0.0.1:65080/")])
    excluded_urls = []
    # We should have root url, huge form page, target and target with POST method
    assert len([__ async for __ in explorer.async_explore(start_urls, excluded_urls)]) == 3


@pytest.mark.asyncio
async def test_explorer_filtering():
    """
    Added an empty yolo.js file to keep this test stable on PHP ≥8.4.

    Since PHP 8.4, the built-in server returns index.html (HTTP 200) for
    missing static files like /yolo.js instead of 404. That caused the
    crawler to follow extra links from index.html. The dummy JS file
    restores the previous behavior.
    """
    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:65080/"))
    scope = Scope(Request("http://127.0.0.1:65080/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())
    start_urls = deque([Request("http://127.0.0.1:65080/filters.html")])
    excluded_urls = []
    results = {resource.url async for resource, response in explorer.async_explore(start_urls, excluded_urls)}
    # We should have current URL and JS URL but without query string.
    # CSS URL should be excluded
    assert results == {"http://127.0.0.1:65080/filters.html", "http://127.0.0.1:65080/yolo.js"}


@pytest.mark.skipif(php_version_id() < 80400, reason="index.html fallback of the PHP built-in server needs PHP >= 8.4")
@pytest.mark.asyncio
async def test_explorer_for_non_existing_files():
    """
    PHP built-in server (PHP ≥8.4) falls back to index.html for missing paths.
    Requesting /non_existent.html (nonexistent) therefore serves index.html, from
    which the crawler discovers huge_form.html, then its form action target.php.
    This test asserts that discovery chain.
    """
    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:65080/"))
    scope = Scope(Request("http://127.0.0.1:65080/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())
    start_urls = deque([Request("http://127.0.0.1:65080/non_existent.html")])
    excluded_urls = []
    results = {resource.url async for resource, response in explorer.async_explore(start_urls, excluded_urls)}

    assert results == {"http://127.0.0.1:65080/non_existent.html",
                       "http://127.0.0.1:65080/huge_form.html",
                       "http://127.0.0.1:65080/target.php"
                       }


@pytest.mark.asyncio
@respx2.mock
async def test_cookies():
    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(200, text="Hello there!", headers={"Set-Cookie": "foo=bar; Path=/"})
    )

    def print_headers_callback(request):
        return httpx2.Response(200, json=dict(request.headers))

    respx2.get("http://perdu.com/cookies").mock(side_effect=print_headers_callback)

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_get(Request("http://perdu.com/"))
        assert "foo=bar" in response.headers["set-cookie"]
        response = await crawler.async_get(Request("http://perdu.com/cookies"))
        assert "foo=bar" in response.content


@pytest.mark.asyncio
@respx2.mock
async def test_drop_cookies():
    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(200, text="Hello there!", headers={"Set-Cookie": "foo=bar; Path=/"})
    )

    def print_headers_callback(request):
        return httpx2.Response(200, json=dict(request.headers))

    respx2.get("http://perdu.com/cookies").mock(side_effect=print_headers_callback)

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), drop_cookies=True)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_get(Request("http://perdu.com/"))
        assert "foo=bar" in response.headers["set-cookie"]
        response = await crawler.async_get(Request("http://perdu.com/cookies"))
        assert "foo=bar" not in response.content


def test_save_and_restore_state():
    # Create a temporary file
    temp_file = NamedTemporaryFile(suffix=".json")  # pylint: disable=consider-using-with
    # Get its names
    filename = temp_file.name
    # Delete it
    temp_file.close()
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    scope = Scope(Request("http://perdu.com/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())
    # Load on unexisting file
    explorer.load_saved_state(filename)
    assert not explorer._hostnames
    # Modify state, save it
    explorer._hostnames = {"perdu.com"}
    explorer.save_state(filename)
    # State is the same after saving
    assert explorer._hostnames == {"perdu.com"}

    # New empty explorer
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    explorer = Explorer(crawler_configuration, scope, Event())
    # Load previous state
    explorer.load_saved_state(filename)
    assert explorer._hostnames == {"perdu.com"}
    os.unlink(filename)


def test_load_unreadable_state_is_ignored(tmp_path):
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    scope = Scope(Request("http://perdu.com/"), "folder")

    for content in (b"\x80\x04not json", b'{"hostnames": ["perdu.com"]}', b'{"file_counts": [], "pattern_counts": {}, "hostnames": 1}'):
        state_file = tmp_path / "state.json"
        state_file.write_bytes(content)
        explorer = Explorer(crawler_configuration, scope, Event())
        explorer._hostnames = {"kept.com"}
        explorer.load_saved_state(str(state_file))
        # Unreadable state leaves the explorer untouched instead of raising
        assert explorer._hostnames == {"kept.com"}


@pytest.mark.asyncio
@respx2.mock
async def test_explorer_extract_links():
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), drop_cookies=True)
    scope = Scope(Request("http://perdu.com/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())

    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(
            200,
            text="""<html><body>
            <a href="http://perdu.com/index.html"></a>
            <a href="https://perdu.com/secure_index.html"></a>
            <a href="//perdu.com/protocol_relative.html"></a>
            <a href="//lol.com/protocol_relative.html"></a>
            <a href="http://perdu.com:8000/other_port.html"></a>
            <a href="http://microsoft.com/other_domain.html"></a>
            <a href="welcome.html"></a>
            <a href="/about.html"></a>
            <form method="POST" action="http://perdu.com/valid_form.html">
            <input name="field" type="hidden" value="hello"/></form>
            <form method="POST" action="http://external.com/external_form.html">
            <input name="field" type="hidden" value="hello"/></form>
            """
        )
    )

    request = Request("http://perdu.com/")
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(request)
        results = list(explorer.extract_links(response, request))
        # We should get 6 resources as the âth from the form will also be used as url
        assert len(results) == 6


MALFORMED_URL = "//[v1.x]:9[a"


@pytest.mark.parametrize("content_type, body", [
    ("text/html", f"<a href='{MALFORMED_URL}'></a><a href='/next'></a>"),
    ("text/html", f"<base href='{MALFORMED_URL}'><a href='/next'></a>"),
    ("text/html", f"<form action='{MALFORMED_URL}'><input name='a'></form><a href='/next'></a>"),
    ("text/html", f"<script src='{MALFORMED_URL}'></script><a href='/next'></a>"),
    ("application/javascript", 'var api = "http://[" + address + "]/"; var routes = [{path: "next"}];'),
])
@pytest.mark.asyncio
@respx2.mock
async def test_malformed_url_does_not_hide_the_other_links(content_type, body):
    # An address in brackets that can't be parsed raised a ValueError: the whole page was lost, and the headless
    # browser stopped
    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(200, text=body, headers={"Content-Type": content_type})
    )
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    explorer = Explorer(crawler_configuration, Scope(Request("http://perdu.com/"), "folder"), Event())
    request = Request("http://perdu.com/")
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(request)

    assert "http://perdu.com/next" in {found.url for found in explorer.extract_links(response, request)}
    if content_type == "text/html":
        html = Html(response.content, response.url)
        assert "http://perdu.com/next" in {found.url for found in extract_requests(html, request)}


@pytest.mark.asyncio
@respx2.mock
async def test_explorer_extract_links_caps_repeated_parameters():
    # Regression test for issue #252: a link that keeps appending the same parameter
    # must not produce an ever-growing URL. The crawler caps repeated parameter names.
    from wapitiCore.net.explorer import MAX_PARAMETER_OCCURRENCES

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), drop_cookies=True)
    scope = Scope(Request("http://perdu.com/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())

    repeated = "".join(f"&selectedPageVersions={i}" for i in range(58, 0, -1))
    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(
            200,
            text=f'<html><body><a href="/script?pageId=1{repeated}">link</a></body></html>',
        )
    )

    request = Request("http://perdu.com/")
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(request)
        results = list(explorer.extract_links(response, request))

    # The crawler also adds the path-only variant ("/script"), so look at the one with params
    with_params = [req for req in results if req.get_params]
    assert len(with_params) == 1
    kept = [value for name, value in with_params[0].get_params if name == "selectedPageVersions"]
    assert len(kept) == MAX_PARAMETER_OCCURRENCES
    # The first occurrences are kept, so the capped URL is stable when more are appended
    assert kept == ["58", "57", "56", "55", "54"]


def test_filter_query_string():
    # Nothing to remove: the query string is returned as it was given, broken encoding included
    query_string = "q=a+b&r=a%20b&&x=%E9&y=%ZZ&flag&z=1;id"
    assert filter_query_string(query_string, set()) == query_string

    # The parameters to ignore are compared decoded, what is kept is left untouched
    assert filter_query_string("q=a+b&s%69d=1&&x=%E9&sid", {"sid"}) == "q=a+b&&x=%E9"
    assert filter_query_string("q=a+b&id=1;sid=2&x=1", {"sid"}) == "q=a+b&x=1"
    assert filter_query_string("sid=1", {"sid"}) == ""

    assert filter_query_string("a=1&a=2&b=%20&a=3", set(), max_occurrences=2) == "a=1&a=2&b=%20"


@pytest.mark.asyncio
@respx2.mock
async def test_explorer_extract_links_keeps_the_query_string_as_given():
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), drop_cookies=True)
    scope = Scope(Request("http://perdu.com/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())
    explorer.forbidden_parameters = {"sid"}

    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(
            200,
            text=(
                '<html><body><a href="/script?q=a+b&amp;r=a%20b&amp;sid=42&amp;x=%E9&amp;y=%ZZ">link</a>'
                '<a href="/only?sid=42">other</a></body></html>'
            ),
        )
    )

    request = Request("http://perdu.com/")
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(request)
        results = list(explorer.extract_links(response, request))

    # A link left without parameter gives the same URL as its path-only variant
    assert sorted({req.url for req in results}) == [
        "http://perdu.com/only",
        "http://perdu.com/script",
        "http://perdu.com/script?q=a+b&r=a%20b&x=%E9&y=%ZZ",
    ]
    assert all(req.link_depth == 1 for req in results)


@pytest.mark.asyncio
@respx2.mock
async def test_explorer_extract_links_removes_forbidden_parameters_from_forms():
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), drop_cookies=True)
    scope = Scope(Request("http://perdu.com/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())
    explorer.forbidden_parameters = {"sid"}

    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(
            200,
            text=(
                '<html><body>'
                '<form action="/search"><input name="q" value="a b"><input type="hidden" name="sid" value="42">'
                '</form>'
                '<form method="POST" action="/login?sid=42&amp;lang=%E9">'
                '<input name="user" value="admin"><input type="hidden" name="sid" value="42"></form>'
                '</body></html>'
            ),
        )
    )

    request = Request("http://perdu.com/")
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(request)
        results = list(explorer.extract_links(response, request))

    # The form actions are also followed as links, without the fields of the forms
    search = [req for req in results if req.path == "http://perdu.com/search" and req.get_params]
    assert [(req.method, req.url) for req in search] == [("GET", "http://perdu.com/search?q=a%20b")]

    # The query string of the action is filtered in its wire form, the body of the form is left as is
    login = [req for req in results if req.method == "POST"]
    assert len(login) == 1
    assert login[0].url == "http://perdu.com/login?lang=%E9"
    assert login[0].post_params == [["user", "admin"], ["sid", "42"]]
    assert login[0].referer == "http://perdu.com/"


@pytest.mark.asyncio
@respx2.mock
async def test_explorer_extract_links_from_js():
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), drop_cookies=True)
    scope = Scope(Request("http://perdu.com/"), "folder")
    explorer = Explorer(crawler_configuration, scope, Event())

    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(
            200,
            text="""Hello there!
        <a href="http://perdu.com/index.html"></a>
        <script src="main-es5.1211ab72babef8.js"></script>
        """
        )
    )

    respx2.get("http://perdu.com/main-es5.1211ab72babef8.js").mock(
        return_value=httpx2.Response(
            200,
            text="""
            AytR: function (e, t, n) {
                'use strict';n.d(t, 'a', (function () {return r}));
                const r = {
                    web: "http://perdu.com/",
                    host: "http://host.perdu.com/",
                    api: "http://perdu.com/api",
                }
            };
            const Ke = [{path: "/admin",submenu: [{path: "/admin/profile",submenu: []},{path: "/admin/users/add",submenu: []}]}],
            Ye = [{path: "/dashboard",submenu: [{path: "/dashboard/results",submenu: []},{path: "/dashboard/result.json",submenu: []}]}];
            router.navigate(["secret", "path"]); router.createUrlTree(["this", "is", "my" + "_path"]);
            router.navigateByUrl(this.url + "/api/admin"); router.parseUrl(this.url + "/test");
            """,
            headers={"content-type": "application/javascript"}
        )
    )

    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        request = Request("http://perdu.com/")
        response = await crawler.async_send(request)
        results = list(explorer.extract_links(response, request))
        assert len(results) == 2

        request = Request("http://perdu.com/main-es5.1211ab72babef8.js")
        response = await crawler.async_send(request)

        results = list(explorer.extract_links(response, request))
        # http://host.perdu.com is out of scope since by default scope is folder
        assert len(results) == 12
        assert Request("http://perdu.com/secret/path", "GET", link_depth=1) in results


@pytest.mark.asyncio
@respx2.mock
@pytest.mark.parametrize("action", ["javascript:void(0)", "mailto:contact@perdu.com", "http://perdu.com:abc/form"])
async def test_explorer_keeps_the_page_when_a_form_action_cannot_be_requested(action):
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), drop_cookies=True)
    # The domain scope raises on an empty URL: a form must not end up with one
    scope = Scope(Request("http://perdu.com/"), "domain")
    explorer = Explorer(crawler_configuration, scope, Event())

    respx2.get("http://perdu.com/").mock(
        return_value=httpx2.Response(
            200,
            text=f"""<html><body>
            <a href="/about.html"></a>
            <form method="POST" action="{action}"><input name="field" value="hello"/></form>
            <form method="POST" action="/valid_form.php"><input name="field" value="hello"/></form>
            """
        )
    )

    request = Request("http://perdu.com/")
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(request)
        results = list(explorer.extract_links(response, request))

    # The action of a valid form is also crawled with GET
    assert sorted((result.method, result.url) for result in results) == [
        ("GET", "http://perdu.com/about.html"),
        ("GET", "http://perdu.com/valid_form.php"),
        ("POST", "http://perdu.com/valid_form.php"),
    ]
