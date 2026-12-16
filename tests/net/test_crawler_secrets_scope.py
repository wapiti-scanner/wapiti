"""The headers given by the operator and the HTTP credentials only go to the hosts of the scan scope."""
import base64

import httpx
import pytest
import respx

from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.scope import Scope

BASIC = "Basic " + base64.b64encode(b"admin:s3cret").decode()


def configuration(scope: str = "folder", method: str = "basic", url: str = "http://perdu.com/app/"):
    base_request = Request(url)
    config = CrawlerConfiguration(
        base_request,
        timeout=1,
        user_agent="Wapiti test",
        http_credential=HttpCredential("admin", "s3cret", method),
        headers={"X-Api-Key": "target-key", "User-Agent": "Operator agent", "Accept-Language": "fr-FR"},
    )
    config.scope = Scope(base_request, scope)
    return config


def assert_target_secrets(request: httpx.Request):
    assert request.headers["authorization"] == BASIC
    assert request.headers["x-api-key"] == "target-key"
    assert request.headers["user-agent"] == "Operator agent"
    assert request.headers["accept-language"] == "fr-FR"


def assert_no_target_secret(request: httpx.Request):
    assert "authorization" not in request.headers
    assert "x-api-key" not in request.headers
    # Headers sent anyway get their default value back
    assert request.headers["user-agent"] == "Wapiti test"
    assert request.headers["accept-language"] == "en-US"


@respx.mock
@pytest.mark.asyncio
async def test_target_host_gets_the_secrets_outside_of_the_scanned_folder():
    route = respx.get("http://perdu.com/other/").mock(return_value=httpx.Response(200))
    async with AsyncCrawler.with_configuration(configuration()) as crawler:
        await crawler.async_get(Request("http://perdu.com/other/"))

    assert_target_secrets(route.calls.last.request)


@respx.mock
@pytest.mark.asyncio
async def test_offsite_redirect_gets_no_secret():
    respx.get("http://perdu.com/app/swagger.json").mock(
        return_value=httpx.Response(302, headers={"Location": "https://other.example/x"})
    )
    other_route = respx.get("https://other.example/x").mock(return_value=httpx.Response(200, text="{}"))
    async with AsyncCrawler.with_configuration(configuration()) as crawler:
        response = await crawler.async_get(
            Request("http://perdu.com/app/swagger.json"), follow_redirects=True, allow_offsite_redirects=True
        )

    assert response.status == 200
    assert_target_secrets(respx.calls[0].request)
    assert_no_target_secret(other_route.calls.last.request)


@respx.mock
@pytest.mark.asyncio
async def test_url_out_of_scope_gets_no_secret():
    route = respx.get("https://docs.example/swagger.json").mock(return_value=httpx.Response(200, text="{}"))
    async with AsyncCrawler.with_configuration(configuration()) as crawler:
        await crawler.async_get(Request("https://docs.example/swagger.json"))

    assert_no_target_secret(route.calls.last.request)


@respx.mock
@pytest.mark.asyncio
async def test_domain_scope_gives_the_secrets_to_subdomains():
    api_route = respx.get("https://api.perdu.com/").mock(return_value=httpx.Response(200))
    other_route = respx.get("https://perdu.org/").mock(return_value=httpx.Response(200))
    async with AsyncCrawler.with_configuration(configuration("domain")) as crawler:
        await crawler.async_get(Request("https://api.perdu.com/"))
        await crawler.async_get(Request("https://perdu.org/"))

    assert_target_secrets(api_route.calls.last.request)
    assert_no_target_secret(other_route.calls.last.request)


@respx.mock
@pytest.mark.asyncio
async def test_without_scope_only_the_base_host_gets_the_secrets():
    target_route = respx.get("http://perdu.com/").mock(return_value=httpx.Response(200))
    other_route = respx.get("http://other.example/").mock(return_value=httpx.Response(200))
    config = configuration()
    config.scope = None
    async with AsyncCrawler.with_configuration(config) as crawler:
        await crawler.async_get(Request("http://perdu.com/"))
        await crawler.async_get(Request("http://other.example/"))

    assert_target_secrets(target_route.calls.last.request)
    assert_no_target_secret(other_route.calls.last.request)


@respx.mock
@pytest.mark.asyncio
async def test_internationalized_target_host_gets_the_secrets():
    route = respx.get("http://xn--acadmie-franaise-npb1a.fr/").mock(return_value=httpx.Response(200))
    config = configuration(url="http://académie-française.fr/")
    async with AsyncCrawler.with_configuration(config) as crawler:
        await crawler.async_get(Request("http://académie-française.fr/"))

    assert_target_secrets(route.calls.last.request)


def digest_challenge(request: httpx.Request) -> httpx.Response:
    if "authorization" in request.headers:
        return httpx.Response(200, text="OK")
    return httpx.Response(401, headers={"WWW-Authenticate": 'Digest realm="test", nonce="abc", qop="auth"'})


@respx.mock
@pytest.mark.asyncio
async def test_digest_still_works_on_the_target_but_not_elsewhere():
    target_route = respx.get("http://perdu.com/app/").mock(side_effect=digest_challenge)
    other_route = respx.get("http://other.example/").mock(side_effect=digest_challenge)
    async with AsyncCrawler.with_configuration(configuration(method="digest")) as crawler:
        target_response = await crawler.async_get(Request("http://perdu.com/app/"))
        other_response = await crawler.async_get(Request("http://other.example/"))

    assert target_response.status == 200
    assert target_route.calls.last.request.headers["authorization"].startswith("Digest ")
    assert other_response.status == 401
    assert other_route.call_count == 1
