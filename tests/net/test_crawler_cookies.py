"""The cookies set by the target are sent back byte for byte, whatever they hold."""
from http.cookiejar import CookieJar

import httpx
import pytest
import respx

from wapitiCore.main.getcookie import save_cookies
from wapitiCore.net import Request
from wapitiCore.net.async_stickycookie import AsyncStickyCookie
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.jsoncookie import JsonCookie
from wapitiCore.net.proxy import Flow, ProxyRequest

ROOT = "http://perdu.com/"


def set_cookie(*values: bytes, status: int = 200, **headers) -> httpx.Response:
    raw_headers = [(b"Set-Cookie", value) for value in values]
    raw_headers += [(name.replace("_", "-").encode(), value.encode()) for name, value in headers.items()]
    return httpx.Response(status, headers=raw_headers)


def sent_cookies(call) -> list:
    return [value for name, value in call.request.headers.raw if name.lower() == b"cookie"]


def crawler_for(**kwargs) -> AsyncCrawler:
    return AsyncCrawler.with_configuration(CrawlerConfiguration(Request(ROOT), timeout=1, **kwargs))


@pytest.mark.parametrize(
    "cookie",
    [
        b"id=1",
        "city=Orl\u00e9ans".encode("utf-8"),
        "city=Orl\u00e9ans".encode("latin-1"),
        "\u540d=\u65e5\u672c".encode("utf-8"),
        b"x=\xff\xfe",
    ],
)
@respx.mock
@pytest.mark.asyncio
async def test_cookie_is_sent_back_as_received(cookie):
    respx.get(ROOT).mock(return_value=set_cookie(cookie + b"; Path=/; HttpOnly"))
    respx.route().mock(return_value=httpx.Response(200))
    async with crawler_for() as crawler:
        first, page, form = Request(ROOT), Request(f"{ROOT}page"), Request(f"{ROOT}form", post_params=[["a", "b"]])
        for request in (first, page, form):
            await crawler.async_send(request)
        assert len(crawler.cookie_jar) == 1

    assert [sent_cookies(call) for call in respx.calls] == [[], [cookie], [cookie]]
    # What the reports and the session show
    assert (b"Cookie", cookie) in page.sent_headers.raw
    assert (b"Cookie", cookie) in form.sent_headers.raw


@respx.mock
@pytest.mark.asyncio
async def test_cookies_of_different_encodings():
    respx.get(ROOT).mock(return_value=set_cookie(b"a=\xc3\xa9", b"b=\xe9", b"c=3"))
    respx.get(f"{ROOT}page").mock(return_value=httpx.Response(200))
    async with crawler_for(headers={"X-City": "Orl\u00e9ans"}) as crawler:
        await crawler.async_get(Request(ROOT))
        await crawler.async_get(Request(f"{ROOT}page"))

    assert sent_cookies(respx.calls.last) == [b"a=\xc3\xa9; b=\xe9; c=3"]


@respx.mock
@pytest.mark.asyncio
async def test_cookies_through_redirects():
    """Set by a redirect, changed by the next one, and not sent to another host"""
    respx.get(ROOT).mock(return_value=set_cookie(b"a=\xe9", status=302, Location="/two"))
    respx.get(f"{ROOT}two").mock(return_value=set_cookie(b"a=\xe8", status=302, Location="https://other.example/"))
    respx.get("https://other.example/").mock(return_value=httpx.Response(302, headers={"Location": f"{ROOT}end"}))
    respx.get(f"{ROOT}end").mock(return_value=httpx.Response(200))
    async with crawler_for() as crawler:
        await crawler.async_get(Request(ROOT), follow_redirects=True, allow_offsite_redirects=True)

    assert [sent_cookies(call) for call in respx.calls] == [[], [b"a=\xe9"], [], [b"a=\xe8"]]


@respx.mock
@pytest.mark.asyncio
async def test_expired_and_dropped_cookies():
    respx.get(ROOT).mock(return_value=set_cookie(b"a=\xe9"))
    respx.get(f"{ROOT}logout").mock(return_value=set_cookie(b"a=; Max-Age=0"))
    respx.get(f"{ROOT}page").mock(return_value=httpx.Response(200))
    async with crawler_for() as crawler:
        for path in ("", "logout", "page"):
            await crawler.async_get(Request(ROOT + path))
    assert sent_cookies(respx.calls.last) == []

    async with crawler_for(drop_cookies=True) as crawler:
        await crawler.async_get(Request(ROOT))
        await crawler.async_get(Request(f"{ROOT}page"))
    assert sent_cookies(respx.calls.last) == []


@respx.mock
@pytest.mark.asyncio
async def test_cookie_header_of_a_module_replaces_the_jar():
    respx.get(ROOT).mock(return_value=set_cookie(b"a=\xe9"))
    respx.get(f"{ROOT}page").mock(return_value=httpx.Response(200))
    async with crawler_for() as crawler:
        await crawler.async_get(Request(ROOT))
        await crawler.async_get(Request(f"{ROOT}page"), headers={"Cookie": "payload"})

    assert sent_cookies(respx.calls.last) == [b"payload"]


@respx.mock
@pytest.mark.asyncio
async def test_configured_jar_is_shared():
    """The login functions read the cookies in the jar they gave, even when it was empty"""
    respx.get(ROOT).mock(return_value=set_cookie(b"a=1"))
    jar = CookieJar()
    async with crawler_for(cookies=jar) as crawler:
        await crawler.async_get(Request(ROOT))
        assert crawler.cookie_jar is jar

    assert [(cookie.name, cookie.value) for cookie in jar] == [("a", "1")]


@pytest.mark.parametrize("known", [None, b"known=\xe9"])
@pytest.mark.parametrize("cookie", [b"nonce=1", b"nonce=\xc3\xa9"])
@respx.mock
@pytest.mark.asyncio
async def test_cookie_set_during_digest_authentication(cookie, known):
    """The request is sent again with the cookies of the 401 response"""
    respx.get(f"{ROOT}first").mock(return_value=set_cookie(known) if known else httpx.Response(200))
    respx.get(ROOT).mock(side_effect=[
        set_cookie(cookie, status=401, WWW_Authenticate='Digest realm="r", nonce="abc", qop="auth"'),
        httpx.Response(200),
    ])
    async with crawler_for(http_credential=HttpCredential("user", "pass", "digest")) as crawler:
        await crawler.async_get(Request(f"{ROOT}first"))
        response = await crawler.async_get(Request(ROOT))

    assert response.status == 200
    assert sent_cookies(respx.calls.last) == [b"; ".join(filter(None, [known, cookie]))]


@respx.mock
@pytest.mark.asyncio
async def test_refused_digest_response_keeps_its_cookies():
    """Modules such as wapp read the cookies of the response"""
    respx.get(ROOT).mock(
        return_value=set_cookie(b"n=1", status=401, WWW_Authenticate='Digest realm="r", nonce="abc", qop="auth"')
    )
    async with crawler_for(http_credential=HttpCredential("user", "bad", "digest")) as crawler:
        response = await crawler.async_get(Request(ROOT))

    assert len(respx.calls) == 2
    assert dict(response.cookies) == {"n": "1"}


@respx.mock
@pytest.mark.asyncio
async def test_place_of_the_cookie_header():
    """The order of the headers can be looked at by the target: it is the one httpx gives"""
    respx.get(ROOT).mock(return_value=set_cookie(b"a=1"))
    respx.route().mock(return_value=httpx.Response(200))
    async with crawler_for() as crawler:
        await crawler.async_send(Request(ROOT))
        for request in (
                Request(f"{ROOT}page"),
                Request(f"{ROOT}form", post_params=[["a", "b"]], referer=ROOT),
                Request(f"{ROOT}file", file_params=[["f", ("x", b"y", "text/plain")]], enctype="multipart/form-data"),
                Request(f"{ROOT}empty", method="POST"),
        ):
            await crawler.async_send(request)

    names = [[name.decode().lower() for name, _ in call.request.headers.raw] for call in respx.calls][1:]
    assert names[0][-2:] == ["accept", "cookie"]
    assert names[1][-4:] == ["content-type", "referer", "cookie", "content-length"]
    assert names[2][-4:] == ["accept", "cookie", "content-length", "content-type"]
    assert names[3][:2] == ["host", "content-length"]
    assert names[3][-2:] == ["content-type", "cookie"]


@pytest.mark.parametrize(
    "cookie, path, expected",
    [
        # The target sent is raw, but the cookies are those of the path without dot segments
        (b"a=1; Path=/app", "b/../app/x", [b"a=1"]),
        (b"a=1; Path=/app", "app/../etc/passwd", []),
        (b"a=1; Path=/app", "application", []),
        # Without Path: the directory of the page that set it
        (b"a=1", "dir/other", [b"a=1"]),
        (b"a=1", "other", []),
        (b"a=1; Path=/caf\xe9", "caf%E9/x", [b"a=1"]),
        ("a=1; Path=/caf\u00e9".encode("utf-8"), "caf%C3%A9/x", [b"a=1"]),
    ],
)
@respx.mock
@pytest.mark.asyncio
async def test_path_of_the_cookies(cookie, path, expected):
    respx.get(f"{ROOT}dir/page").mock(return_value=set_cookie(b"other=1; Path=/unused", cookie))
    respx.route().mock(return_value=httpx.Response(200))
    async with crawler_for() as crawler:
        await crawler.async_get(Request(f"{ROOT}dir/page"))
        assert len(crawler.cookie_jar) == 2
        await crawler.async_get(Request(ROOT + path))

    assert sent_cookies(respx.calls.last) == expected


@respx.mock
@pytest.mark.asyncio
async def test_headless_browser_sends_the_same_bytes():
    respx.get(ROOT).mock(return_value=set_cookie(b"a=\xe9", b"b=\xc3\xa9"))
    async with crawler_for() as crawler:
        await crawler.async_get(Request(ROOT))
        flow = Flow(ProxyRequest("GET", "http", "perdu.com", 80, "/", httpx.Headers()))
        await AsyncStickyCookie(crawler.cookie_jar).request(flow)

    assert [value for name, value in flow.request.headers.raw if name == b"cookie"] == [b"a=\xe9; b=\xc3\xa9"]


@respx.mock
@pytest.mark.asyncio
async def test_getcookie_saves_and_prints_any_name(tmp_path, capsys):
    respx.get(ROOT).mock(return_value=set_cookie(b"x\xff=\xe9"))
    jar = CookieJar()
    async with crawler_for(cookies=jar) as crawler:
        await crawler.async_get(Request(ROOT))

    filename = str(tmp_path / "cookies.json")
    save_cookies(filename, "perdu.com", jar)
    assert "x\\udcff" in capsys.readouterr().out

    # The bytes are the same once read back from the file
    json_cookie = JsonCookie()
    json_cookie.load(filename)
    async with crawler_for(cookies=json_cookie.cookiejar("perdu.com")) as crawler:
        await crawler.async_get(Request(ROOT))
    assert sent_cookies(respx.calls.last) == [b"x\xff=\xe9"]
