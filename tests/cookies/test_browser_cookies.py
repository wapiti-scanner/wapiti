from http.cookiejar import Cookie, CookieJar
from types import SimpleNamespace
from unittest import mock

import httpx
import pytest

from wapitiCore.controller.wapiti import Wapiti
from wapitiCore.net import Request
from wapitiCore.net.async_stickycookie import AsyncStickyCookie


def browser_cookie(host: str, name: str) -> Cookie:
    """A cookie built the way browser_cookie3 does, from the host stored by the browser."""
    return Cookie(
        0, name, "1", None, False, host, host.startswith("."), host.startswith("."), "/",
        True, False, None, False, None, None, {}, False
    )


@pytest.mark.parametrize(
    "base_url, host",
    [
        # Browsers store the host without the port, and IPv6 addresses between brackets
        ("http://localhost:8080/", "localhost"),
        ("http://intranet/", "intranet"),
        ("http://[::1]:8080/", "[::1]"),
        ("http://127.0.0.1:8080/", "127.0.0.1"),
        ("http://www.example.test:8080/", "www.example.test"),
        ("http://www.example.test/", ".example.test"),
    ],
)
@pytest.mark.parametrize("browser", ["firefox", "chrome"])
def test_browser_cookies_are_sent(tmp_path, base_url, host, browser):
    jar = CookieJar()
    jar.set_cookie(browser_cookie(host, "session"))
    wapiti = Wapiti(Request(base_url), session_dir=str(tmp_path))

    with mock.patch(f"wapitiCore.controller.wapiti.browser_cookie3.{browser}", return_value=jar):
        wapiti.load_browser_cookies(browser)

    request = httpx.Client(cookies=wapiti.crawler_configuration.cookies).build_request("GET", base_url)
    assert request.headers.get("cookie") == "session=1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "base_url, host, request_host",
    [
        ("http://localhost:8080/", "localhost", "localhost"),
        ("http://intranet/", "intranet", "intranet"),
        ("http://[::1]:8080/", "[::1]", "::1"),
        ("http://127.0.0.1:8080/", "127.0.0.1", "127.0.0.1"),
        ("http://www.example.test:8080/", "www.example.test", "www.example.test"),
    ],
)
async def test_browser_cookies_are_sent_by_headless_proxy(tmp_path, base_url, host, request_host):
    """The intercepting proxy used in headless mode injects the browser cookies too."""
    jar = CookieJar()
    jar.set_cookie(browser_cookie(host, "session"))
    wapiti = Wapiti(Request(base_url), session_dir=str(tmp_path))

    with mock.patch("wapitiCore.controller.wapiti.browser_cookie3.firefox", return_value=jar):
        wapiti.load_browser_cookies("firefox")

    sticky = AsyncStickyCookie(wapiti.crawler_configuration.cookies)
    flow = SimpleNamespace(
        request=SimpleNamespace(host=request_host, port=8080, target="/", headers={}),
        metadata={},
    )
    await sticky.request(flow)
    assert flow.request.headers.get("cookie") == "session=1"


def test_browser_cookies_keep_domain_cookies(tmp_path):
    """A cookie set for a dotless parent domain is still sent to its subdomains, the source jar is left as is."""
    jar = CookieJar()
    cookie = browser_cookie(".localhost", "session")
    jar.set_cookie(cookie)
    wapiti = Wapiti(Request("http://app.localhost/"), session_dir=str(tmp_path))

    with mock.patch("wapitiCore.controller.wapiti.browser_cookie3.chrome", return_value=jar):
        wapiti.load_browser_cookies("chrome")

    request = httpx.Client(cookies=wapiti.crawler_configuration.cookies).build_request("GET", "http://app.localhost/")
    assert request.headers.get("cookie") == "session=1"
    assert cookie.domain == ".localhost"
