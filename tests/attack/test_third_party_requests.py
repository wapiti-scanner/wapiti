"""Requests sent to hosts which are not the target must not carry the secrets given for the target."""
from http.cookiejar import Cookie, CookieJar
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import respx

from wapitiCore.attack.mod_ssrf import ModuleSsrf
from wapitiCore.attack.mod_wapp import ModuleWapp
from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential
from wapitiCore.net.crawler import AsyncCrawler


def target_configuration() -> CrawlerConfiguration:
    cookies = CookieJar()
    cookies.set_cookie(Cookie(
        0, "session", "target-session", None, False, "perdu.com", True, False, "/", True,
        False, None, False, None, None, {}
    ))
    return CrawlerConfiguration(
        Request("http://perdu.com/"),
        timeout=7,
        proxy="http://127.0.0.1:8080/",
        http_credential=HttpCredential("admin", "s3cret"),
        headers={"X-Api-Key": "target-key", "Authorization": "Bearer target-token"},
        cookies=cookies,
        max_page_size=1234,
    )


def assert_no_target_secret(request: httpx.Request):
    assert "authorization" not in request.headers
    assert "x-api-key" not in request.headers
    assert "cookie" not in request.headers


def test_third_party_configuration_keeps_network_settings_only():
    configuration = target_configuration().for_third_party("https://api.github.com/")
    assert configuration.base_request.url == "https://api.github.com/"
    assert configuration.timeout == 7
    assert configuration.proxy == "http://127.0.0.1:8080/"
    assert configuration.max_page_size == 1234
    assert configuration.http_credential is None
    assert configuration.headers is None
    assert configuration.cookies is None


@pytest.mark.asyncio
@respx.mock
async def test_wapp_cve_index_download(tmp_path):
    route = respx.get("https://api.github.com/repos/wapiti-scanner/nvd-web-cves/releases/latest").mock(
        return_value=httpx.Response(200, json={"assets": []})
    )
    configuration = without_proxy(target_configuration())
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    async with AsyncCrawler.with_configuration(configuration) as crawler:
        module = ModuleWapp(crawler, persister, {}, configuration)
        assert await module.get_nvd_release_data() == {"assets": []}

    assert route.call_count == 1
    assert_no_target_secret(route.calls.last.request)


@pytest.mark.asyncio
@respx.mock
async def test_ssrf_endpoint_polling():
    target_route = respx.get("http://perdu.com/").mock(return_value=httpx.Response(200))
    endpoint_route = respx.get(url__startswith="https://wapiti3.ovh/get_ssrf.php").mock(
        return_value=httpx.Response(200, json={})
    )
    configuration = without_proxy(target_configuration())
    async with AsyncCrawler.with_configuration(configuration) as crawler:
        module = ModuleSsrf(crawler, AsyncMock(), {}, configuration)
        with patch("wapitiCore.attack.mod_ssrf.sleep", AsyncMock()):
            await module.finish()
        # The target itself still gets its credentials
        await crawler.async_send(Request("http://perdu.com/"))

    assert endpoint_route.call_count == 1
    assert_no_target_secret(endpoint_route.calls.last.request)
    assert target_route.calls.last.request.headers["x-api-key"] == "target-key"
    assert target_route.calls.last.request.headers["cookie"] == "session=target-session"


def without_proxy(configuration: CrawlerConfiguration) -> CrawlerConfiguration:
    # respx intercepts requests at the transport level, but no proxy should be involved in these tests
    configuration.proxy = None
    return configuration
