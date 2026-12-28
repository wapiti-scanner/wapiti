import asyncio
import gzip
import json
from collections import deque
from http.cookiejar import Cookie, CookieJar
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest

from wapitiCore.net import Request
from wapitiCore.net.async_stickycookie import AsyncStickyCookie, default_path, is_public_suffix, path_match
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.cookies import mitm_jar_to_cookiejar
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.intercepting_explorer import (
    mitm_to_wapiti_request, MitmFlowToWapitiRequests, launch_headless_explorer, launch_proxy, InterceptingExplorer
)
from wapitiCore.net.proxy import Flow, ProxyRequest, ProxyResponse
from wapitiCore.net.response import Response
from wapitiCore.net.scope import Scope


def make_request(method: str, url: str, content: bytes = b"", headers: dict = None) -> ProxyRequest:
    parts = httpx.URL(url)
    return ProxyRequest(
        method=method,
        scheme=parts.scheme,
        host=parts.host,
        port=parts.port or {"http": 80, "https": 443}[parts.scheme],
        target=parts.raw_path.decode(),
        headers=httpx.Headers(headers or {}),
        content=content,
    )


def make_response(status_code: int, content: bytes = b"", headers: dict = None, **kwargs) -> ProxyResponse:
    return ProxyResponse(status_code, httpx.Headers(headers or {}), content, **kwargs)


def make_addon(queue: asyncio.Queue = None, headers: dict = None, drop_cookies: bool = False):
    scope = Scope(Request("http://example.com/"), "folder")
    return MitmFlowToWapitiRequests(
        queue or asyncio.Queue(), lambda _: httpx.Headers(headers or {}), scope, drop_cookies
    )


@pytest.mark.asyncio
async def test_addon_only_gives_the_operator_headers_to_the_scope():
    scope = Scope(Request("http://example.com/"), "folder")
    config = CrawlerConfiguration(
        Request("http://example.com/"),
        user_agent="Default agent",
        headers={"User-Agent": "Operator agent", "X-Api-Key": "target-key"},
    )
    config.scope = scope
    crawler = AsyncCrawler.with_configuration(config)
    addon = MitmFlowToWapitiRequests(asyncio.Queue(), crawler.headers_for_host, scope)
    target_flow = Flow(make_request("GET", "http://example.com/page"))
    other_flow = Flow(make_request("GET", "https://cdn.other.example/lib.js"))
    await addon.request(target_flow)
    await addon.request(other_flow)

    assert target_flow.request.headers["x-api-key"] == "target-key"
    assert target_flow.request.headers["user-agent"] == "Operator agent"
    assert "x-api-key" not in other_flow.request.headers
    assert other_flow.request.headers["user-agent"] == "Default agent"
    await crawler.close()


@pytest.mark.parametrize("value", ["caf\u00e9", b"caf\xe9".decode("utf-8", "surrogateescape")])
@pytest.mark.asyncio
async def test_addon_keeps_the_bytes_of_the_operator_headers(value):
    scope = Scope(Request("http://example.com/"), "folder")
    config = CrawlerConfiguration(Request("http://example.com/"), headers={"User-Agent": value, "X-Name": value})
    config.scope = scope
    async with AsyncCrawler.with_configuration(config) as crawler:
        addon = MitmFlowToWapitiRequests(asyncio.Queue(), crawler.headers_for_host, scope)
        target_flow = Flow(make_request("GET", "http://example.com/", headers={"User-Agent": "Firefox", "X-Last": "1"}))
        other_flow = Flow(make_request("GET", "https://other.example/", headers={"User-Agent": "Firefox"}))
        await addon.request(target_flow)
        await addon.request(other_flow)

    raw_value = value.encode("utf-8", "surrogateescape")
    # The headers of the browser keep their place
    assert target_flow.request.headers.raw[0] == (b"User-Agent", raw_value)
    assert target_flow.request.headers.raw[1] == (b"X-Last", b"1")
    assert (b"X-Name", raw_value) in target_flow.request.headers.raw
    assert raw_value not in [value for _, value in other_flow.request.headers.raw]


class TestInterceptingExplorer:
    @pytest.fixture
    def mitm_request(self):
        return make_request(
            "GET",
            "http://example.com/",
            headers={"Host": "example.com", "Referer": "http://some.referer/"}
        )

    def test_mitm_to_wapiti_request_get(self, mitm_request):
        wapiti_request = mitm_to_wapiti_request(mitm_request)

        assert isinstance(wapiti_request, Request)
        assert wapiti_request.url == "http://example.com/"
        assert wapiti_request.method == "GET"
        assert wapiti_request.referer == "http://some.referer/"
        assert wapiti_request.post_params == []
        assert wapiti_request.enctype == ""

        expected_headers = httpx.Headers([
            ("host", "example.com"),
            ("referer", "http://some.referer/"),
        ])
        assert wapiti_request.headers == expected_headers

    def test_url_with_port_and_query_string(self):
        wapiti_request = mitm_to_wapiti_request(make_request("GET", "https://example.com:8443/search?q=a%20b&x="))
        assert wapiti_request.url == "https://example.com:8443/search?q=a%20b&x="
        assert wapiti_request.get_params == [["q", "a b"], ["x", ""]]

    def test_post_urlencoded(self):
        mitm_request = make_request(
            "POST",
            "http://example.com/login",
            content=b"user=test&pass=1%263&empty=",
            headers={"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"}
        )

        wapiti_request = mitm_to_wapiti_request(mitm_request)
        assert wapiti_request.method == "POST"
        assert wapiti_request.post_params == [["user", "test"], ["pass", "1&3"], ["empty", ""]]
        # the parameters of the content type are kept as the browser sent them
        assert wapiti_request.enctype == "application/x-www-form-urlencoded; charset=UTF-8"
        # The body is the one the browser sent
        assert wapiti_request.body == "user=test&pass=1%263&empty="

    def test_post_urlencoded_body_is_kept_as_sent(self):
        body = b"q=a+b&r=a%20b&&x=%ZZ&flag&y='or'1"
        mitm_request = make_request(
            "POST",
            "http://example.com/search",
            content=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )

        wapiti_request = mitm_to_wapiti_request(mitm_request)
        assert wapiti_request.body == body.decode()
        assert wapiti_request.post_params == [
            ["q", "a b"], ["r", "a b"], ["x", "%ZZ"], ["flag", None], ["y", "'or'1"]
        ]

    def test_urlencoded_body_without_a_form_method(self):
        mitm_request = make_request(
            "DELETE",
            "http://example.com/item",
            content=b"id=1",
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )

        wapiti_request = mitm_to_wapiti_request(mitm_request)
        assert wapiti_request.post_params == [("id", "1")]
        assert wapiti_request.body == "id=1"

    def test_post_multipart_with_file(self):
        file_content = bytes(range(256)) + b"\r\n--not a boundary\r\n"
        body = (
            b'--XyZ\r\nContent-Disposition: form-data; name="title"\r\n\r\nsome title\r\n'
            b'--XyZ\r\nContent-Disposition: form-data; name="upload"; filename="pic.png"\r\n'
            b"Content-Type: image/png\r\n\r\n" + file_content + b"\r\n"
            b"--XyZ--\r\n"
        )
        mitm_request = make_request(
            "POST",
            "http://example.com/upload",
            content=body,
            headers={"Content-Type": "multipart/form-data; boundary=XyZ"}
        )

        wapiti_request = mitm_to_wapiti_request(mitm_request)
        assert wapiti_request.enctype == "multipart/form-data"
        assert wapiti_request.is_multipart
        assert wapiti_request.post_params == [("title", "some title")]
        # File fields are kept with their name, their type and their exact content
        assert wapiti_request.file_params == [["upload", ("pic.png", file_content, "image/png")]]

    @pytest.mark.parametrize("content_type", ["application/json", "application/json; charset=utf-8"])
    def test_post_json(self, content_type):
        json_data = {"key": "value"}
        mitm_request = make_request(
            "POST",
            "http://example.com/api",
            content=json.dumps(json_data).encode(),
            headers={"Content-Type": content_type}
        )

        wapiti_request = mitm_to_wapiti_request(mitm_request)
        assert wapiti_request.method == "POST"
        assert wapiti_request.post_params == json.dumps(json_data)
        assert wapiti_request.enctype == content_type

    def test_post_invalid_json(self):
        mitm_request = make_request(
            "POST",
            "http://example.com/api",
            content=b'THISISDOPE',  # Invalid JSON
            headers={"Content-Type": "application/json"}
        )

        wapiti_request = mitm_to_wapiti_request(mitm_request)
        assert wapiti_request is None

    def test_post_raw_body(self):
        mitm_request = make_request(
            "POST",
            "http://example.com/soap",
            content=b"<a>b</a>",
            headers={"Content-Type": "text/xml"}
        )

        wapiti_request = mitm_to_wapiti_request(mitm_request)
        assert wapiti_request.post_params == "<a>b</a>"
        assert wapiti_request.enctype == "text/xml"

    @pytest.fixture
    def flow(self, mitm_request):
        return Flow(mitm_request)

    @pytest.mark.asyncio
    async def test_mitm_flow_addon_request(self, flow):
        addon = make_addon(headers={"User-Agent": "Wapiti/yolo", "Accept-Encoding": "gzip, deflate, br"})
        flow.request.headers["Accept-Encoding"] = "gzip, deflate, br, zstd"

        await addon.request(flow)
        assert flow.request.headers["User-Agent"] == "Wapiti/yolo"
        # The browser must not ask for a compression Wapiti is unable to decode
        assert flow.request.headers["Accept-Encoding"] == "gzip, deflate, br"

    @pytest.mark.asyncio
    async def test_mitm_flow_addon_response(self, flow):
        queue = asyncio.Queue()
        addon = make_addon(queue)

        flow.response = make_response(200, b"Hello", {"Content-Type": "text/html"})
        await addon.response(flow)

        request, response = await queue.get()
        assert isinstance(request, Request)
        assert isinstance(response, Response)
        assert response.content == "Hello"

    @pytest.mark.parametrize(
        "content_type, fetch_dest",
        [
            ("text/xml", None),
            ("text/xml; charset=utf-8", None),
            ("application/xml", "document"),
            ("Application/SOAP+XML; charset=utf-8", None),
            # other XML types only when a script of the page asked for them
            ("application/atom+xml", "empty"),
        ],
    )
    @pytest.mark.asyncio
    async def test_mitm_flow_addon_xml_exchange(self, content_type, fetch_dest):
        # A SOAP call made by a script of the page or by a client of the service: the answer must reach its
        # caller untouched and the request must be recorded with its body
        queue = asyncio.Queue()
        addon = make_addon(queue)
        body = "<soap:Envelope xmlns:soap='urn:s'><soap:Body><user>é</user></soap:Body></soap:Envelope>".encode()
        headers = {"Host": "example.com", "Content-Type": "text/xml; charset=UTF-8", "SOAPAction": '"urn:GetUser"'}
        if fetch_dest:
            headers["Sec-Fetch-Dest"] = fetch_dest
        flow = Flow(make_request("POST", "http://example.com/ws", content=body, headers=headers))
        flow.response = make_response(200, b"<answer>ok</answer>", {"Content-Type": content_type})
        await addon.response(flow)

        assert flow.response.content == b"<answer>ok</answer>"
        request, response = queue.get_nowait()
        assert request.method == "POST"
        assert request.post_params == body.decode()
        assert request.body_bytes == body
        assert request.enctype.startswith("text/xml")
        assert request.headers["SOAPAction"] == '"urn:GetUser"'
        assert response.content == "<answer>ok</answer>"

    @pytest.mark.parametrize(
        "content_type, fetch_dest",
        [
            # the browser would download those when it navigates to them
            ("application/rss+xml", "document"),
            ("application/vnd.google-earth.kml+xml", "iframe"),
            ("application/gpx+xml", None),
            # not XML documents
            ("application/xml-dtd", "empty"),
            ("application/x-xml", None),
            ("application/octet-stream", "empty"),
        ],
    )
    @pytest.mark.parametrize("streamed", [False, True])
    @pytest.mark.asyncio
    async def test_mitm_flow_addon_xml_download(self, content_type, fetch_dest, streamed):
        queue = asyncio.Queue()
        addon = make_addon(queue)
        headers = {"Host": "example.com"}
        if fetch_dest:
            headers["Sec-Fetch-Dest"] = fetch_dest
        flow = Flow(make_request("GET", "http://example.com/export", headers=headers))
        flow.response = make_response(
            200, b"" if streamed else b"<rss/>", {"Content-Type": content_type}, streamed=streamed
        )
        await addon.response(flow)

        assert queue.empty()
        assert flow.response.content == b"Lasciate ogne speranza, voi ch'intrate."
        assert flow.response.streamed is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize("value", ["Orl\u00e9ans".encode("utf-8"), "Orl\u00e9ans".encode("latin-1")])
    async def test_mitm_flow_addon_non_ascii_headers(self, value):
        """A page must not be lost because of a header which is not ASCII, in the request or in the response"""
        queue = asyncio.Queue()
        flow = Flow(make_request("GET", "http://example.com/page", headers={b"X-City": value}))
        flow.response = make_response(200, b"<html></html>", {"Content-Type": "text/html", b"X-Author": value})

        await make_addon(queue).response(flow)

        request, response = queue.get_nowait()
        assert (b"X-City", value) in request.headers.raw
        assert (b"X-Author", value) in response.headers.raw

    @pytest.mark.asyncio
    async def test_mitm_flow_addon_media_type_case(self, flow):
        # A media type is case-insensitive
        queue = asyncio.Queue()
        addon = make_addon(queue)
        flow.response = make_response(200, b"Hello", {"Content-Type": "Text/HTML; charset=UTF-8"})
        await addon.response(flow)

        assert flow.response.content == b"Hello"
        assert not queue.empty()

    @pytest.mark.asyncio
    async def test_mitm_flow_addon_compressed_response(self, flow):
        queue = asyncio.Queue()
        addon = make_addon(queue)

        flow.response = make_response(
            200, gzip.compress(b"<html>Hello</html>"), {"Content-Type": "text/html", "Content-Encoding": "gzip"}
        )
        await addon.response(flow)

        __, response = await queue.get()
        assert response.content == "<html>Hello</html>"

    @pytest.mark.asyncio
    async def test_mitm_flow_addon_redirection_keeps_its_body(self, flow):
        queue = asyncio.Queue()
        addon = make_addon(queue)

        flow.response = make_response(
            302, b"<a href='/secret'>moved</a>", {"Content-Type": "text/html", "Location": "/elsewhere"}
        )
        await addon.response(flow)

        __, response = await queue.get()
        assert response.status == 302
        assert response.content == "<a href='/secret'>moved</a>"
        assert flow.response.status_code == 302

    @pytest.mark.asyncio
    async def test_mitm_flow_addon_out_of_scope_redirection(self, flow):
        queue = asyncio.Queue()
        addon = make_addon(queue)

        flow.response = make_response(302, b"", {"Content-Type": "text/html", "Location": "https://evil.example/"})
        await addon.response(flow)

        # The browser is not sent outside the scope and nothing is recorded
        assert queue.empty()
        assert flow.response.status_code == 200
        assert flow.response.media_type == "text/plain"

    @pytest.mark.parametrize(
        "location",
        ["http://example.com:80/elsewhere", "http://EXAMPLE.COM/elsewhere"],
    )
    @pytest.mark.asyncio
    async def test_mitm_flow_addon_in_scope_redirection_as_written(self, flow, location):
        # The Location header is checked as written: the default port or
        # an upper-case host still names the scope, so the redirect is
        # neither blanked nor dropped.
        queue = asyncio.Queue()
        addon = make_addon(queue)

        flow.response = make_response(
            302, b"<a href='/elsewhere'>moved</a>", {"Content-Type": "text/html", "Location": location}
        )
        await addon.response(flow)

        __, response = queue.get_nowait()
        assert response.status == 302
        assert flow.response.status_code == 302
        assert flow.response.headers["location"] == location

    @pytest.mark.parametrize("location", ["http://[bad]/x", "http://[::1/x"])
    @pytest.mark.asyncio
    async def test_mitm_flow_addon_malformed_ipv6_redirection(self, flow, location):
        # A malformed IPv6 host in the Location header is out of scope,
        # not an exception escaping the addon.
        queue = asyncio.Queue()
        addon = make_addon(queue)

        flow.response = make_response(302, b"", {"Content-Type": "text/html", "Location": location})
        await addon.response(flow)

        assert queue.empty()
        assert flow.response.status_code == 200
        assert flow.response.media_type == "text/plain"

    @pytest.mark.parametrize(
        "headers",
        [
            {"Content-Type": "application/zip", "Content-Encoding": "gzip"},
            {"Content-Type": "text/html", "Content-Disposition": "attachment; filename=a.html"},
        ],
        ids=["not displayed by browsers", "forced download"]
    )
    @pytest.mark.parametrize("streamed", [False, True])
    @pytest.mark.asyncio
    async def test_mitm_flow_addon_download(self, flow, headers, streamed):
        queue = asyncio.Queue()
        addon = make_addon(queue)

        flow.response = make_response(200, b"" if streamed else b"PK...", headers, streamed=streamed)
        await addon.response(flow)

        assert queue.empty()
        assert flow.response.content == b"Lasciate ogne speranza, voi ch'intrate."
        assert flow.response.media_type == "text/plain"
        # The proxy must send our text, as is, in place of the body of the server
        assert flow.response.streamed is False
        assert "content-encoding" not in flow.response.headers
        assert "content-disposition" not in flow.response.headers

    @pytest.mark.parametrize(
        "response",
        [
            make_response(404, b"Not found", {"Content-Type": "text/html"}),
            make_response(101, b"", {"Upgrade": "websocket", "Connection": "Upgrade"}, streamed=True),
            make_response(200, b"", {"Content-Type": "text/event-stream"}, streamed=True),
            make_response(200, b"", {"Content-Type": "text/html"}, streamed=True),
            make_response(200, b"GIF89a", {"Content-Type": "image/gif"}),
        ],
        ids=["client error", "websocket", "server-sent events", "too big to be kept", "image"]
    )
    @pytest.mark.asyncio
    async def test_mitm_flow_addon_ignored_responses(self, flow, response):
        queue = asyncio.Queue()
        addon = make_addon(queue)
        expected = (response.status_code, response.content, response.streamed, dict(response.headers))

        flow.response = response
        await addon.response(flow)

        # Nothing is recorded and the browser gets the response of the server
        assert queue.empty()
        assert (response.status_code, response.content, response.streamed, dict(response.headers)) == expected

    @pytest.mark.asyncio
    async def test_mitm_flow_addon_drop_cookies(self, flow):
        addon = make_addon(drop_cookies=True)
        flow.response = make_response(200, b"Hello", {"Content-Type": "text/html", "Set-Cookie": "a=b"})
        await addon.response(flow)

        assert "set-cookie" not in flow.response.headers

    @pytest.mark.asyncio
    async def test_sticky_cookies(self):
        jar = CookieJar()
        addon = AsyncStickyCookie(jar)

        flow = Flow(make_request("GET", "https://example.com/app/login"))
        flow.response = ProxyResponse(
            200,
            httpx.Headers([
                ("Set-Cookie", "session=abc; Path=/app; HttpOnly"),
                ("Set-Cookie", "lang=fr; Expires=Wed, 01 Jan 2099 00:00:00 GMT"),
                ("Set-Cookie", "old=1; Max-Age=0"),
                ("Set-Cookie", "other=1; Domain=elsewhere.org"),
            ]),
        )
        await addon.response(flow)
        # Without a Path attribute, the path is the directory of the request (RFC 6265)
        assert dict(addon.jar) == {
            ("example.com", 443, "/app"): {"session": "abc", "lang": "fr"},
        }

        # Cookies are sent back according to their path
        flow = Flow(make_request("GET", "https://example.com/app/account"))
        await addon.request(flow)
        assert sorted(flow.request.headers["cookie"].split("; ")) == ["lang=fr", "session=abc"]

        flow = Flow(make_request("GET", "https://example.com/"))
        flow.response = make_response(200, b"", {"Set-Cookie": "lang=en"})
        await addon.request(flow)
        assert "cookie" not in flow.request.headers
        await addon.response(flow)
        assert addon.jar[("example.com", 443, "/")] == {"lang": "en"}

        flow = Flow(make_request("GET", "https://elsewhere.org/"))
        await addon.request(flow)
        assert "cookie" not in flow.request.headers

        # A cookie is removed when the server expires it
        flow = Flow(make_request("GET", "https://example.com/app/logout"))
        flow.response = make_response(200, b"", {"Set-Cookie": "lang=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"})
        await addon.response(flow)
        assert dict(addon.jar) == {
            ("example.com", 443, "/app"): {"session": "abc"},
            ("example.com", 443, "/"): {"lang": "en"},
        }

        cookies = list(mitm_jar_to_cookiejar(addon.jar))
        assert sorted((cookie.name, cookie.value, cookie.domain, cookie.path) for cookie in cookies) == [
            ("lang", "en", ".example.com", "/"),
            ("session", "abc", ".example.com", "/app"),
        ]

    @pytest.mark.asyncio
    async def test_sticky_cookies_ignore_public_suffixes(self):
        addon = AsyncStickyCookie(CookieJar())

        flow = Flow(make_request("GET", "http://evil-shop.co.uk/"))
        flow.response = ProxyResponse(
            200,
            httpx.Headers([
                ("Set-Cookie", "mark=1; Domain=.com; Path=/"),
                ("Set-Cookie", "sid=2; Domain=.CO.UK; Path=/"),
                ("Set-Cookie", "kept=4; Domain=.evil-shop.co.uk; Path=/"),
            ]),
        )
        await addon.response(flow)
        assert dict(addon.jar) == {(".evil-shop.co.uk", 80, "/"): {"kept": "4"}}

        for url in ("http://www.victimshop.co.uk/checkout", "http://www.mybank.com/login"):
            flow = Flow(make_request("GET", url))
            await addon.request(flow)
            assert "cookie" not in flow.request.headers

        cookies = list(mitm_jar_to_cookiejar(addon.jar))
        assert [(cookie.name, cookie.domain) for cookie in cookies] == [("kept", ".evil-shop.co.uk")]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "host, domain",
        [
            ("evil.github.io", "github.io"),  # private section of the public suffix list
            ("evil.corp", ".corp"),  # unknown single-label top-level domain
            ("evil.local", "local"),
        ],
    )
    async def test_sticky_cookies_ignore_other_suffixes(self, host, domain):
        addon = AsyncStickyCookie(CookieJar())
        flow = Flow(make_request("GET", f"http://{host}/"))
        flow.response = make_response(200, b"", {"Set-Cookie": f"mark=1; Domain={domain}; Path=/"})
        await addon.response(flow)
        assert not addon.jar

    @pytest.mark.asyncio
    async def test_sticky_cookies_domain_without_leading_dot(self):
        # Domain=example.com is Domain=.example.com: it was dropped when set by www.example.com
        addon = AsyncStickyCookie(CookieJar())
        flow = Flow(make_request("GET", "http://www.example.com/"))
        flow.response = make_response(200, b"", {"Set-Cookie": "a=1; Domain=Example.com; Path=/"})
        await addon.response(flow)
        assert dict(addon.jar) == {(".example.com", 80, "/"): {"a": "1"}}

        for url in ("http://example.com/", "http://shop.example.com/"):
            flow = Flow(make_request("GET", url))
            await addon.request(flow)
            assert flow.request.headers["cookie"] == "a=1"

        flow = Flow(make_request("GET", "http://notexample.com/"))
        await addon.request(flow)
        assert "cookie" not in flow.request.headers

    @pytest.mark.asyncio
    async def test_sticky_cookies_dotless_host(self):
        addon = AsyncStickyCookie(CookieJar())
        flow = Flow(make_request("GET", "http://intranet/"))
        flow.response = make_response(200, b"", {"Set-Cookie": "a=1; Domain=intranet; Path=/"})
        await addon.response(flow)
        assert dict(addon.jar) == {("intranet", 80, "/"): {"a": "1"}}

    @pytest.mark.asyncio
    async def test_sticky_cookies_of_a_sibling_path(self):
        addon = AsyncStickyCookie(CookieJar())
        flow = Flow(make_request("GET", "http://example.com/admin/login"))
        flow.response = make_response(200, b"", {"Set-Cookie": "a=1; Path=/admin"})
        await addon.response(flow)

        flow = Flow(make_request("GET", "http://example.com/admin/users"))
        await addon.request(flow)
        assert flow.request.headers["cookie"] == "a=1"

        flow = Flow(make_request("GET", "http://example.com/administrator"))
        await addon.request(flow)
        assert "cookie" not in flow.request.headers

    @pytest.mark.parametrize(
        "target, path, expected",
        [
            ("/", "/", True),
            ("/admin", "/", True),
            ("/admin", "/admin", True),
            ("/admin/", "/admin", True),
            ("/admin/users", "/admin", True),
            ("/admin?next=/", "/admin", True),
            ("/admin/users", "/admin/", True),
            ("/admin", "/admin/", False),
            ("/administrator", "/admin", False),
            ("/administrator/", "/admin", False),
            ("/?next=/admin", "/admin", False),
        ],
    )
    def test_path_match(self, target, path, expected):
        assert path_match(target, path) is expected

    def test_sticky_cookies_initial_jar_without_public_suffixes(self):
        # The jar of a login done by httpx may hold a cookie for .co.uk
        jar = CookieJar()
        for name, domain in (("mark", ".co.uk"), ("kept", ".evil-shop.co.uk")):
            jar.set_cookie(Cookie(
                version=0, name=name, value="1", port=None, port_specified=False, domain=domain,
                domain_specified=True, domain_initial_dot=True, path="/", path_specified=True, secure=False,
                expires=None, discard=True, comment=None, comment_url=None, rest={},
            ))
        addon = AsyncStickyCookie(jar)
        assert dict(addon.jar) == {("evil-shop.co.uk", 0, "/"): {"kept": "1"}}

    @pytest.mark.asyncio
    async def test_sticky_cookies_public_suffix_of_the_host_itself(self):
        # A site whose host is a public suffix (RFC 6265 section 5.3 step 5): the cookie is only for that host
        addon = AsyncStickyCookie(CookieJar())

        flow = Flow(make_request("GET", "https://github.io/"))
        flow.response = make_response(200, b"", {"Set-Cookie": "a=1; Domain=github.io; Path=/"})
        await addon.response(flow)
        assert dict(addon.jar) == {("github.io", 443, "/"): {"a": "1"}}

        flow = Flow(make_request("GET", "https://devl00p.github.io/"))
        await addon.request(flow)
        assert "cookie" not in flow.request.headers

    @pytest.mark.parametrize(
        "domain, host, expected",
        [
            ("co.uk", "shop.co.uk", True),
            ("github.io", "evil.github.io", True),
            ("corp", "evil.corp", True),  # no dot
            ("example.com", "www.example.com", False),
            ("github.io", "github.io", False),  # the host itself
            ("co.uk", "", True),  # initial jar: no host
            # IP addresses: mitmproxy gives the IPv6 host without brackets
            ("192.168.1.10", "192.168.1.10", False),
            ("10.0.0.1", "192.168.1.10", False),  # left to domain_match, which refuses another address
            ("::1", "::1", False),
            ("::2", "::1", True),  # no dot
        ],
    )
    def test_is_public_suffix(self, domain, host, expected):
        assert is_public_suffix(domain, host) is expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "url, domain, other_url",
        [
            ("http://192.168.1.10/", "192.168.1.10", "http://10.0.0.1/"),
            ("http://[::1]:8080/", "::1", "http://[::2]:8080/"),
        ],
    )
    async def test_sticky_cookies_ip_host(self, url, domain, other_url):
        addon = AsyncStickyCookie(CookieJar())
        for set_cookie in ("a=1; Path=/", f"b=2; Domain={domain}; Path=/"):
            flow = Flow(make_request("GET", url))
            flow.response = make_response(200, b"", {"Set-Cookie": set_cookie})
            await addon.response(flow)

        flow = Flow(make_request("GET", url))
        await addon.request(flow)
        assert sorted(flow.request.headers["cookie"].split("; ")) == ["a=1", "b=2"]

        flow = Flow(make_request("GET", other_url))
        await addon.request(flow)
        assert "cookie" not in flow.request.headers

    @pytest.mark.asyncio
    @pytest.mark.parametrize("domain", ["10.0.0.1", "1.10", "168.1.10"])
    async def test_sticky_cookies_ip_host_other_domain(self, domain):
        # 1.10 is a string suffix of 192.168.1.10, but an address only matches itself
        addon = AsyncStickyCookie(CookieJar())
        flow = Flow(make_request("GET", "http://192.168.1.10/"))
        flow.response = make_response(200, b"", {"Set-Cookie": f"a=1; Domain={domain}; Path=/"})
        await addon.response(flow)
        assert not addon.jar

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "url, domain, sent_to, not_sent_to",
        [
            ("http://localhost:8080/", "localhost", "http://localhost:8080/", "http://other.localhost:8080/"),
            ("http://app.localhost/", "app.localhost", "http://x.app.localhost/", "http://other.localhost/"),
            ("http://nas.local/", "nas.local", "http://nas.local/", "http://printer.local/"),
            ("http://www.app.lan/", "app.lan", "http://api.app.lan/", "http://other.lan/"),
            ("http://app.corp.internal/", "corp.internal", "http://wiki.corp.internal/", "http://evil.internal/"),
        ],
    )
    async def test_sticky_cookies_local_hostnames(self, url, domain, sent_to, not_sent_to):
        # Names of the local network, missing from the public suffix list: the site gets its own domain
        addon = AsyncStickyCookie(CookieJar())
        flow = Flow(make_request("GET", url))
        flow.response = make_response(200, b"", {"Set-Cookie": f"a=1; Domain={domain}; Path=/"})
        await addon.response(flow)

        flow = Flow(make_request("GET", sent_to))
        await addon.request(flow)
        assert flow.request.headers["cookie"] == "a=1"
        flow = Flow(make_request("GET", not_sent_to))
        await addon.request(flow)
        assert "cookie" not in flow.request.headers

    @pytest.mark.asyncio
    @pytest.mark.parametrize("url, domain", [
        ("http://app.localhost/", "localhost"),
        ("http://www.app.lan/", "lan"),
        ("http://app.corp.internal/", "internal"),
    ])
    async def test_sticky_cookies_local_top_level_names(self, url, domain):
        # A single label shared by the whole local network is refused, like a public suffix
        addon = AsyncStickyCookie(CookieJar())
        flow = Flow(make_request("GET", url))
        flow.response = make_response(200, b"", {"Set-Cookie": f"a=1; Domain={domain}; Path=/"})
        await addon.response(flow)
        assert not addon.jar

    @pytest.mark.asyncio
    async def test_launch_proxy_records_what_goes_through(self, tmp_path):
        queue = asyncio.Queue()
        scope = Scope(Request("http://127.0.0.1/"), "domain")

        async def handle(reader, writer):
            await reader.readuntil(b"\r\n\r\n")
            body = b"<html><a href='/next'>next</a></html>"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=42\r\n"
                b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body
            )
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        server_port = server.sockets[0].getsockname()[1]
        with patch("wapitiCore.net.intercepting_explorer.SqlPersister.CONFIG_DIR", str(tmp_path)):
            # Find a free port for the proxy
            probe = await asyncio.start_server(handle, "127.0.0.1", 0)
            proxy_port = probe.sockets[0].getsockname()[1]
            probe.close()
            await probe.wait_closed()

            task = asyncio.create_task(
                launch_proxy(proxy_port, queue, lambda _: httpx.Headers({"User-Agent": "Wapiti"}), CookieJar(), scope)
            )
            try:
                async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{proxy_port}") as client:
                    for __ in range(50):
                        try:
                            response = await client.get(f"http://127.0.0.1:{server_port}/index?a=b")
                            break
                        except httpx.TransportError:
                            await asyncio.sleep(0.05)
            finally:
                task.cancel()
                jar = await task
                server.close()

        assert response.status_code == 200
        request, wapiti_response = queue.get_nowait()
        assert request.url == f"http://127.0.0.1:{server_port}/index?a=b"
        assert request.headers["user-agent"] == "Wapiti"
        assert "next" in wapiti_response.content
        # The certificate authority was created in the configuration directory
        assert (tmp_path / "ca" / "wapiti-ca.pem").is_file()
        # Cookies seen by the proxy are given back when it stops
        assert dict(jar) == {("127.0.0.1", server_port, "/"): {"sid": "42"}}

    @pytest.mark.asyncio
    async def test_launch_proxy_port_already_used(self, tmp_path):
        stop_event = asyncio.Event()
        busy = await asyncio.start_server(lambda reader, writer: writer.close(), "127.0.0.1", 0)
        busy_port = busy.sockets[0].getsockname()[1]
        try:
            with patch("wapitiCore.net.intercepting_explorer.SqlPersister.CONFIG_DIR", str(tmp_path)):
                scope = Scope(Request("http://example.com/"), "folder")
                jar = await asyncio.wait_for(
                    launch_proxy(
                        busy_port, asyncio.Queue(), lambda _: httpx.Headers(), CookieJar(), scope, stop_event=stop_event
                    ),
                    timeout=5,
                )
        finally:
            busy.close()

        # The crawl is told to stop instead of waiting for requests that will never come
        assert stop_event.is_set()
        assert not jar

    @patch("wapitiCore.net.intercepting_explorer.async_playwright")
    @pytest.mark.asyncio
    async def test_launch_headless_explorer(self, mock_async_playwright):
        stop_event = asyncio.Event()
        to_explore = deque()
        to_explore.append(Request("http://example.com"))
        scope = Scope(Request("http://example.com"), "folder")

        mock_page = AsyncMock()
        mock_page.content.return_value = "<html><a href='/page2'>Link</a></html>"
        mock_page.url = "http://example.com/"
        mock_page.query_selector_all.return_value = []
        # Registering event handlers is synchronous in Playwright
        mock_page.on = Mock()
        mock_page.remove_listener = Mock()

        async def goto_with_delay(*args, **kwargs):  # pylint: disable=unused-argument
            await asyncio.sleep(0.2)

        mock_page.goto.side_effect = goto_with_delay

        mock_context = AsyncMock()
        mock_context.new_page.return_value = mock_page
        mock_browser = AsyncMock()
        mock_browser.new_context.return_value = mock_context
        mock_playwright = AsyncMock()
        mock_playwright.firefox.launch.return_value = mock_browser
        mock_async_playwright.return_value.__aenter__.return_value = mock_playwright

        mock_crawler = AsyncMock()
        mock_crawler.timeout.connect = 5

        explorer_task = asyncio.create_task(
            launch_headless_explorer(
                stop_event,
                mock_crawler,
                to_explore,
                scope,
                8080,
                [],
                [],
            )
        )

        await asyncio.sleep(0.1)
        stop_event.set()
        await explorer_task

        assert len(to_explore) == 1
        assert to_explore[0].url == "http://example.com/page2"

    @patch("wapitiCore.net.intercepting_explorer.launch_proxy")
    @patch("wapitiCore.net.intercepting_explorer.launch_headless_explorer")
    @pytest.mark.asyncio
    async def test_intercepting_explorer_explore(self, mock_launch_headless, mock_launch_proxy):
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("http://example.com"))
        scope = Scope(Request("http://example.com"), "folder")
        explorer = InterceptingExplorer(crawler_config, scope, stop_event, headless="hidden")

        async def mock_explore(*args, **kwargs):  # pylint: disable=unused-argument
            queue = args[1]
            request = Request("http://example.com/test")
            response = Response(httpx.Response(200, text="test"), url="http://example.com/test")
            await queue.put((request, response))
            # In a real scenario, the stop event would be set by another part of the application
            # For this test, we set it after putting one item in the queue.
            stop_event.set()

        mock_launch_proxy.side_effect = mock_explore

        requests = [req async for req, res in explorer.async_explore(deque())]

        assert len(requests) == 1
        assert requests[0].url == "http://example.com/test"
        mock_launch_headless.assert_called_once()

    @pytest.mark.parametrize(
        "headless, expected",
        [
            (
                "no",
                "Launching the intercepting proxy on port 8080. "
                "Configure your browser to use it, press ctrl+c when you are done.",
            ),
            ("hidden", "Launching the intercepting proxy on port 8080 for the headless browser."),
        ],
        ids=["interception only", "headless crawler"],
    )
    @patch("wapitiCore.net.intercepting_explorer.log_blue")
    @patch("wapitiCore.net.intercepting_explorer.launch_proxy")
    @patch("wapitiCore.net.intercepting_explorer.launch_headless_explorer")
    @pytest.mark.asyncio
    async def test_proxy_announcement_depends_on_headless_mode(
        self, mock_launch_headless, mock_launch_proxy, mock_log_blue, headless, expected, tmp_path, monkeypatch
    ):
        # pylint: disable=unused-argument,too-many-positional-arguments
        monkeypatch.setattr("wapitiCore.net.intercepting_explorer.SqlPersister.CONFIG_DIR", str(tmp_path))
        # GIVEN an intercepting explorer whose proxy stops the crawl as soon as it starts
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("http://example.com"))
        scope = Scope(Request("http://example.com"), "folder")
        # The seed fallback would fetch example.com for real once the headless crawl is over
        explorer = InterceptingExplorer(
            crawler_config, scope, stop_event, mitm_port=8080, headless=headless, seed_fallback=False
        )

        async def mock_proxy(*args, **kwargs):  # pylint: disable=unused-argument
            stop_event.set()

        mock_launch_proxy.side_effect = mock_proxy

        # WHEN the crawl runs
        _ = [req async for req, __ in explorer.async_explore(deque([Request("http://example.com/")]))]

        # THEN only a user driving the proxy with their own browser is asked to configure it
        mock_log_blue.assert_any_call(expected)
        # AND is told where to find the certificate to import
        certificate_path = str(tmp_path / "ca" / "wapiti-ca.pem")
        announced = any(certificate_path in str(call.args[0]) for call in mock_log_blue.call_args_list)
        assert announced is (headless == "no")

    @patch("wapitiCore.net.intercepting_explorer.AsyncCrawler")
    @patch("wapitiCore.net.intercepting_explorer.launch_proxy")
    @patch("wapitiCore.net.intercepting_explorer.launch_headless_explorer")
    @pytest.mark.asyncio
    async def test_seed_fallback_covers_uncovered_host(
        self, mock_launch_headless, mock_launch_proxy, mock_crawler_cls
    ):
        # GIVEN a headless crawl that captures nothing (e.g. an index returning 403 that the
        # MITM proxy dropped), so no request is produced for the target host
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("https://example.com/"))
        scope = Scope(Request("https://example.com/"), "folder")
        explorer = InterceptingExplorer(crawler_config, scope, stop_event, headless="hidden")

        async def mock_proxy(*args, **kwargs):  # pylint: disable=unused-argument
            stop_event.set()

        mock_launch_proxy.side_effect = mock_proxy

        # AND a direct (non-proxied) seed fetch that returns the 403 the proxy would have dropped
        seed_response = Response(httpx.Response(403, text="Forbidden"), url="https://example.com/")
        mock_seed_crawler = AsyncMock()
        mock_seed_crawler.async_send.return_value = seed_response
        mock_crawler_cls.with_configuration.return_value.__aenter__.return_value = mock_seed_crawler

        # WHEN exploring
        results = [
            (req, res) async for req, res in explorer.async_explore(deque([Request("https://example.com/")]))
        ]

        # THEN the seed is fetched directly and emitted so host-level modules get their request
        assert len(results) == 1
        assert results[0][0].url == "https://example.com/"
        assert results[0][1].status == 403
        mock_seed_crawler.async_send.assert_awaited_once()
        mock_launch_headless.assert_called_once()

    @patch("wapitiCore.net.intercepting_explorer.AsyncCrawler")
    @patch("wapitiCore.net.intercepting_explorer.launch_proxy")
    @patch("wapitiCore.net.intercepting_explorer.launch_headless_explorer")
    @pytest.mark.asyncio
    async def test_seed_fallback_skips_covered_host(
        self, mock_launch_headless, mock_launch_proxy, mock_crawler_cls
    ):
        # GIVEN a headless crawl that already captured the index (200 html) for the host
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("https://example.com/"))
        scope = Scope(Request("https://example.com/"), "folder")
        explorer = InterceptingExplorer(crawler_config, scope, stop_event, headless="hidden")

        async def mock_proxy(*args, **kwargs):  # pylint: disable=unused-argument
            queue = args[1]
            request = Request("https://example.com/")
            response = Response(httpx.Response(200, text="<html></html>"), url="https://example.com/")
            await queue.put((request, response))
            stop_event.set()

        mock_launch_proxy.side_effect = mock_proxy

        mock_seed_crawler = AsyncMock()
        mock_crawler_cls.with_configuration.return_value.__aenter__.return_value = mock_seed_crawler

        # WHEN exploring
        results = [
            (req, res) async for req, res in explorer.async_explore(deque([Request("https://example.com/")]))
        ]

        # THEN the host is already covered: no direct fetch, no duplicate
        assert len(results) == 1
        assert results[0][1].status == 200
        mock_seed_crawler.async_send.assert_not_awaited()
        mock_launch_headless.assert_called_once()

    @patch("wapitiCore.net.intercepting_explorer.AsyncCrawler")
    @patch("wapitiCore.net.intercepting_explorer.launch_proxy")
    @patch("wapitiCore.net.intercepting_explorer.launch_headless_explorer")
    @pytest.mark.asyncio
    async def test_seed_fallback_disabled_in_both_mode(
        self, mock_launch_headless, mock_launch_proxy, mock_crawler_cls
    ):
        # GIVEN an explorer with the seed fallback disabled (as done in --headless both, where a
        # standard Explorer already seeded every host into the persister)
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("https://example.com/"))
        scope = Scope(Request("https://example.com/"), "folder")
        explorer = InterceptingExplorer(
            crawler_config, scope, stop_event, headless="hidden", seed_fallback=False
        )

        async def mock_proxy(*args, **kwargs):  # pylint: disable=unused-argument
            stop_event.set()

        mock_launch_proxy.side_effect = mock_proxy

        mock_seed_crawler = AsyncMock()
        mock_crawler_cls.with_configuration.return_value.__aenter__.return_value = mock_seed_crawler

        # WHEN exploring an uncovered host
        results = [
            (req, res) async for req, res in explorer.async_explore(deque([Request("https://example.com/")]))
        ]

        # THEN no fallback fetch happens: the standard crawler already covered the host
        assert results == []
        mock_seed_crawler.async_send.assert_not_awaited()
        mock_launch_headless.assert_called_once()

    @patch("wapitiCore.net.intercepting_explorer.AsyncCrawler")
    @patch("wapitiCore.net.intercepting_explorer.launch_proxy")
    @patch("wapitiCore.net.intercepting_explorer.launch_headless_explorer")
    @pytest.mark.asyncio
    async def test_seed_fallback_honors_exclusions(
        self, mock_launch_headless, mock_launch_proxy, mock_crawler_cls
    ):
        # GIVEN a headless crawl that captures nothing for the host
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("https://example.com/"))
        scope = Scope(Request("https://example.com/"), "folder")
        explorer = InterceptingExplorer(crawler_config, scope, stop_event, headless="hidden")

        async def mock_proxy(*args, **kwargs):  # pylint: disable=unused-argument
            stop_event.set()

        mock_launch_proxy.side_effect = mock_proxy

        mock_seed_crawler = AsyncMock()
        mock_crawler_cls.with_configuration.return_value.__aenter__.return_value = mock_seed_crawler

        # WHEN the seed URL matches an exclusion pattern
        results = [
            (req, res) async for req, res in explorer.async_explore(
                deque([Request("https://example.com/")]),
                excluded_urls=["https://example.com/*"],
            )
        ]

        # THEN the fallback skips it instead of fetching it directly
        assert results == []
        mock_seed_crawler.async_send.assert_not_awaited()
        mock_launch_headless.assert_called_once()

    @patch("wapitiCore.net.intercepting_explorer.click_in_webpage", new_callable=AsyncMock)
    @patch("wapitiCore.net.intercepting_explorer.async_playwright")
    @pytest.mark.asyncio
    async def test_launch_headless_explorer_respects_budget(
        self, mock_async_playwright, _mock_click
    ):
        stop_event = asyncio.Event()
        to_explore = deque([Request("http://example.com/ajax/popular?offset=0")])
        scope = Scope(Request("http://example.com"), "folder")

        visited = []
        pattern_hits = {}
        current_offset = 0

        mock_page = AsyncMock()
        mock_page.url = "http://example.com/ajax/popular?offset=0"
        mock_page.on = Mock()
        mock_page.remove_listener = Mock()

        async def fake_goto(url, **_kwargs):
            nonlocal current_offset
            visited.append(url)
            current_offset += 5
            mock_page.url = url

        async def fake_content():
            return f"<html><a href='/ajax/popular?offset={current_offset}'>Next</a></html>"

        mock_page.goto.side_effect = fake_goto
        mock_page.content.side_effect = fake_content

        mock_context = AsyncMock()
        mock_context.new_page.return_value = mock_page
        mock_browser = AsyncMock()
        mock_browser.new_context.return_value = mock_context
        mock_playwright = AsyncMock()
        mock_playwright.firefox.launch.return_value = mock_browser
        mock_async_playwright.return_value.__aenter__.return_value = mock_playwright

        mock_crawler = AsyncMock()
        mock_crawler.timeout.connect = 5

        def record_nav(req):
            pattern_hits[req.pattern] = pattern_hits.get(req.pattern, 0) + 1

        await launch_headless_explorer(
            stop_event,
            mock_crawler,
            to_explore,
            scope,
            8080,
            set(),
            [],
            wait_time=0.0,
            max_depth=10,
            exceeds_budget=lambda req: pattern_hits.get(req.pattern, 0) >= 3,
            on_navigate=record_nav,
        )

        offset_visits = [url for url in visited if "offset=" in url]
        assert len(offset_visits) == 3

    def test_exceeds_nav_budget_honors_limits(self):
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("http://example.com/"))
        scope = Scope(Request("http://example.com/"), "folder")
        explorer = InterceptingExplorer(crawler_config, scope, stop_event)

        req = Request("http://example.com/dir/page?offset=0")
        assert explorer._exceeds_nav_budget(req) is False  # pylint: disable=protected-access

        explorer.qs_limit = 1
        for _ in range(1000):
            explorer._record_navigation(req)  # pylint: disable=protected-access
        assert explorer._exceeds_nav_budget(req) is True  # pylint: disable=protected-access

        explorer.qs_limit = 0
        assert explorer._exceeds_nav_budget(req) is False  # pylint: disable=protected-access

        explorer.max_files_per_dir = 2
        explorer._nav_file_counts[req.dir_name] = 1  # pylint: disable=protected-access
        assert explorer._exceeds_nav_budget(req) is False  # pylint: disable=protected-access
        explorer._record_navigation(req)  # pylint: disable=protected-access
        assert explorer._exceeds_nav_budget(req) is True  # pylint: disable=protected-access

    @patch("wapitiCore.net.intercepting_explorer.click_in_webpage", new_callable=AsyncMock)
    @patch("wapitiCore.net.intercepting_explorer.async_playwright")
    @pytest.mark.asyncio
    async def test_headless_both_navigates_despite_saturated_saved_counters(
        self, mock_async_playwright, _mock_click
    ):
        stop_event = asyncio.Event()
        crawler_config = CrawlerConfiguration(Request("http://example.com/"))
        scope = Scope(Request("http://example.com/"), "folder")
        explorer = InterceptingExplorer(crawler_config, scope, stop_event, headless="both")
        explorer.qs_limit = 1
        explorer.max_files_per_dir = 2

        seed = Request("http://example.com/ajax/popular?offset=0")
        explorer._pattern_counts[seed.pattern] = 1000  # pylint: disable=protected-access
        explorer._file_counts[seed.dir_name] = 10  # pylint: disable=protected-access

        to_explore = deque([seed])
        visited = []
        current_offset = 0

        mock_page = AsyncMock()
        mock_page.url = seed.url
        mock_page.on = Mock()
        mock_page.remove_listener = Mock()

        async def fake_goto(url, **_kwargs):
            nonlocal current_offset
            visited.append(url)
            current_offset += 5
            mock_page.url = url

        async def fake_content():
            return f"<html><a href='/ajax/popular?offset={current_offset}'>Next</a></html>"

        mock_page.goto.side_effect = fake_goto
        mock_page.content.side_effect = fake_content

        mock_context = AsyncMock()
        mock_context.new_page.return_value = mock_page
        mock_browser = AsyncMock()
        mock_browser.new_context.return_value = mock_context
        mock_playwright = AsyncMock()
        mock_playwright.firefox.launch.return_value = mock_browser
        mock_async_playwright.return_value.__aenter__.return_value = mock_playwright

        mock_crawler = AsyncMock()
        mock_crawler.timeout.connect = 5

        await launch_headless_explorer(
            stop_event,
            mock_crawler,
            to_explore,
            scope,
            8080,
            set(),
            [],
            wait_time=0.0,
            max_depth=10,
            exceeds_budget=explorer._exceeds_nav_budget,  # pylint: disable=protected-access
            on_navigate=explorer._record_navigation,  # pylint: disable=protected-access
        )

        assert len(visited) == 2
        assert visited[0] == seed.url
        assert explorer._pattern_counts[seed.pattern] == 1000  # pylint: disable=protected-access
        assert explorer._file_counts[seed.dir_name] == 10  # pylint: disable=protected-access


def test_mitm_to_wapiti_request_keeps_the_bytes_of_the_body():
    def proxy_request(content: bytes, content_type: str) -> ProxyRequest:
        return ProxyRequest(
            method="POST",
            scheme="http",
            host="perdu.com",
            port=80,
            target="/form",
            headers=httpx.Headers({"Content-Type": content_type}),
            content=content,
        )

    request = mitm_to_wapiti_request(proxy_request(b"name=caf\xe9&x=\x00", "application/x-www-form-urlencoded"))
    assert request.body_bytes == b"name=caf\xe9&x=\x00"
    assert request.post_params == [["name", "caf�"], ["x", "\x00"]]

    request = mitm_to_wapiti_request(proxy_request(b"\x89PNG\xff", "application/octet-stream"))
    assert request.body_bytes == b"\x89PNG\xff"
    assert request.enctype == "application/octet-stream"


@pytest.mark.parametrize(
    "target, path",
    [
        ("/", "/"),
        ("/index.php", "/"),
        ("/other_mock/index.wiki.jsp.html", "/other_mock"),
        ("/a/b/?x=/y/z", "/a/b"),
        ("/a/b#frag/ment", "/a"),
        ("*", "/"),
    ],
)
def test_default_cookie_path(target, path):
    assert default_path(target) == path
