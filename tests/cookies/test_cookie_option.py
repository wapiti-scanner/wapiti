import sys
from http.cookiejar import Cookie, CookieJar
from types import SimpleNamespace
from unittest import mock

import httpx
import pytest

from wapitiCore.main.wapiti import wapiti_main
from wapitiCore.net.async_stickycookie import AsyncStickyCookie
from wapitiCore.net.jsoncookie import cookie_domain


@pytest.mark.asyncio
@pytest.mark.parametrize("browser", ["firefox", "Chrome"])
async def test_browser_name_points_to_browser_login(tmp_path, caplog, browser):
    """Cookies are no longer read from the browser of the user, the error points to --browser-login."""
    testargs = ["wapiti", "-u", "http://www.example.test/", "-c", browser, "--store-session", str(tmp_path)]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "--browser-login" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "host, request_host",
    [
        ("localhost", "localhost"),
        ("intranet", "intranet"),
        ("[::1]", "::1"),
        ("127.0.0.1", "127.0.0.1"),
        ("www.example.test", "www.example.test"),
    ],
)
async def test_initial_cookies_are_sent_by_headless_proxy(host, request_host):
    """The intercepting proxy injects the initial cookies, stored with the domain http.cookiejar expects."""
    jar = CookieJar()
    jar.set_cookie(Cookie(
        0, "session", "1", None, False, cookie_domain(host), True, False, "/",
        True, False, None, False, None, None, {}, False
    ))
    sticky = AsyncStickyCookie(jar)
    flow = SimpleNamespace(
        request=SimpleNamespace(host=request_host, port=8080, target="/", headers=httpx.Headers()),
        metadata={},
    )
    await sticky.request(flow)
    assert flow.request.headers.get("cookie") == "session=1"
