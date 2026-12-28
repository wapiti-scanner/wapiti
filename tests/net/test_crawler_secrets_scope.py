"""The headers given by the operator and the HTTP credentials only go to the hosts of the scan scope."""
import base64
from http.cookiejar import Cookie

import httpx
import pytest
import respx

from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.scope import Scope

BASIC = "Basic " + base64.b64encode(b"admin:s3cret").decode()


def make_cookie(name: str, value: str, domain: str) -> Cookie:
    return Cookie(
        version=0, name=name, value=value, port=None, port_specified=False, domain=domain, domain_specified=True,
        domain_initial_dot=False, path="/", path_specified=True, secure=False, expires=None, discard=True,
        comment=None, comment_url=None, rest={},
    )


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
    assert "authorization" not in other_route.calls.last.request.headers


@respx.mock
@pytest.mark.asyncio
async def test_headers_come_back_when_a_redirect_chain_returns_to_the_target():
    respx.get("http://perdu.com/app/login").mock(
        return_value=httpx.Response(302, headers={"Location": "https://idp.example/auth"})
    )
    idp_route = respx.get("https://idp.example/auth").mock(
        return_value=httpx.Response(302, headers={"Location": "http://perdu.com/app/callback"})
    )
    callback_route = respx.get("http://perdu.com/app/callback").mock(return_value=httpx.Response(200))
    async with AsyncCrawler.with_configuration(configuration()) as crawler:
        response = await crawler.async_get(
            Request("http://perdu.com/app/login"), follow_redirects=True, allow_offsite_redirects=True
        )

    assert response.status == 200
    assert_no_target_secret(idp_route.calls.last.request)
    assert_target_secrets(callback_route.calls.last.request)


@respx.mock
@pytest.mark.asyncio
async def test_operator_cookie_and_jwt_withheld_but_jar_cookies_kept():
    target_route = respx.get("http://perdu.com/").mock(return_value=httpx.Response(200))
    other_route = respx.get("http://other.example/").mock(return_value=httpx.Response(200))
    config = CrawlerConfiguration(
        Request("http://perdu.com/"),
        timeout=1,
        headers={"Cookie": "session=target", "Authorization": "Bearer jwt"},
    )
    config.scope = Scope(config.base_request, "folder")
    async with AsyncCrawler.with_configuration(config) as crawler:
        crawler.cookies.jar.set_cookie(make_cookie("theirs", "1", "other.example"))
        await crawler.async_get(Request("http://perdu.com/"))
        await crawler.async_get(Request("http://other.example/"))

    target_request = target_route.calls.last.request
    assert target_request.headers["cookie"] == "session=target"
    assert target_request.headers["authorization"] == "Bearer jwt"
    other_request = other_route.calls.last.request
    assert other_request.headers["cookie"] == "theirs=1"
    assert "authorization" not in other_request.headers


@respx.mock
@pytest.mark.asyncio
async def test_header_given_by_a_module_is_kept_out_of_scope():
    route = respx.post("http://other.example/api").mock(return_value=httpx.Response(200))
    async with AsyncCrawler.with_configuration(configuration()) as crawler:
        await crawler.async_send(
            Request("http://other.example/api", method="POST", post_params=[["a", "b"]]),
            headers={"X-Api-Key": "module-value"},
        )

    request = route.calls.last.request
    assert request.headers["x-api-key"] == "module-value"
    assert "authorization" not in request.headers


@respx.mock
@pytest.mark.asyncio
async def test_header_names_keep_their_case():
    route = respx.get("http://perdu.com/app/").mock(return_value=httpx.Response(200))
    async with AsyncCrawler.with_configuration(configuration()) as crawler:
        await crawler.async_get(Request("http://perdu.com/app/"))

    assert b"X-Api-Key" in [name for name, _ in route.calls.last.request.headers.raw]


@respx.mock
@pytest.mark.asyncio
async def test_punk_scope_gives_the_secrets_to_every_host():
    route = respx.get("http://other.example/").mock(return_value=httpx.Response(200))
    async with AsyncCrawler.with_configuration(configuration("punk")) as crawler:
        await crawler.async_get(Request("http://other.example/"))

    assert_target_secrets(route.calls.last.request)


@pytest.mark.parametrize("scope", ["folder", "domain"])
@respx.mock
@pytest.mark.asyncio
async def test_ipv6_target_gets_the_secrets(scope):
    route = respx.get("http://[::1]:8080/app/").mock(return_value=httpx.Response(200))
    async with AsyncCrawler.with_configuration(configuration(scope, url="http://[::1]:8080/app/")) as crawler:
        await crawler.async_get(Request("http://[::1]:8080/app/"))

    assert_target_secrets(route.calls.last.request)


@pytest.mark.asyncio
async def test_public_headers_leave_out_the_operator_headers():
    async with AsyncCrawler.with_configuration(configuration()) as crawler:
        public_headers = crawler.headers_for_host("other.example")
        assert crawler.headers_for_host("perdu.com")["x-api-key"] == "target-key"
        assert "x-api-key" not in public_headers
        assert public_headers["user-agent"] == "Wapiti test"
        assert crawler.headers["x-api-key"] == "target-key"


@pytest.mark.parametrize("value", ["cl\u00e9", b"cl\xe9".decode("utf-8", "surrogateescape")])
@respx.mock
@pytest.mark.asyncio
async def test_non_ascii_operator_headers_stay_on_the_target(value):
    """target -> other host -> target: the other host gets none of the values, they are back on the target"""
    raw_value = value.encode("utf-8", "surrogateescape")
    first = respx.get("http://perdu.com/app/").mock(
        return_value=httpx.Response(302, headers={"Location": "https://other.example/"})
    )
    other = respx.get("https://other.example/").mock(
        return_value=httpx.Response(302, headers={"Location": "http://perdu.com/app/back"})
    )
    back = respx.get("http://perdu.com/app/back").mock(return_value=httpx.Response(200))
    config = configuration()
    config.headers = {"X-Api-Key": value, "User-Agent": value, "Cookie": value}
    async with AsyncCrawler.with_configuration(config) as crawler:
        await crawler.async_get(
            Request("http://perdu.com/app/"), follow_redirects=True, allow_offsite_redirects=True
        )
        assert raw_value not in [value for _, value in crawler.headers_for_host("other.example").raw]

    names = {b"x-api-key", b"user-agent", b"cookie"}
    for route in (first, back):
        sent = {name.lower(): value for name, value in route.calls.last.request.headers.raw}
        assert {name: sent.get(name) for name in names} == dict.fromkeys(names, raw_value)

    sent = {name.lower(): value for name, value in other.calls.last.request.headers.raw}
    assert raw_value not in sent.values()
    assert sent[b"user-agent"] == b"Wapiti test"


@pytest.mark.parametrize("method", ["GET", "POST"])
@respx.mock
@pytest.mark.asyncio
async def test_recorded_headers_are_those_sent(method):
    """sent_headers goes to the reports and to the session: it must not show secrets which were withheld"""
    respx.route().mock(return_value=httpx.Response(200))
    config = configuration()
    config.headers["Cookie"] = "session=operator"
    async with AsyncCrawler.with_configuration(config) as crawler:
        for url in ("http://perdu.com/app/", "https://other.example/"):
            request = Request(url, method=method, post_params=[["a", "b"]] if method == "POST" else None)
            # The header of a module is replaced by the one of the operator on the target
            await crawler.async_send(request, headers={"Cookie": "module=1"})
            sent = respx.calls.last.request.headers.raw
            assert [pair for pair in request.sent_headers.raw if pair[0] != b"Authorization"] == \
                [pair for pair in sent if pair[0] != b"Authorization"]


@pytest.mark.parametrize("name", ["user-agent", "USER-AGENT", "User-Agent"])
@respx.mock
@pytest.mark.asyncio
async def test_case_of_the_operator_headers_does_not_matter(name):
    respx.route().mock(return_value=httpx.Response(200))
    config = configuration()
    config.headers = {name: "Operator agent"}
    async with AsyncCrawler.with_configuration(config) as crawler:
        await crawler.async_get(Request("http://perdu.com/app/"))
        await crawler.async_get(Request("https://other.example/"))
        assert crawler.headers_for_host("other.example").get_list("user-agent") == ["Wapiti test"]

    assert respx.calls[0].request.headers.get_list("user-agent") == ["Operator agent"]
    assert respx.calls[1].request.headers.get_list("user-agent") == ["Wapiti test"]


@pytest.mark.parametrize("operator_value", ["ascii", "cl\u00e9", b"cl\xe9".decode("utf-8", "surrogateescape")])
@pytest.mark.parametrize("value", [b"caf\xc3\xa9", b"caf\xe9"])
@pytest.mark.parametrize("method", ["GET", "POST"])
@respx.mock
@pytest.mark.asyncio
async def test_non_ascii_request_header_can_be_replaced(method, value, operator_value):
    """The csrf module gives the headers of the request again, others replace one of them"""
    respx.route().mock(return_value=httpx.Response(200))
    config = configuration()
    config.headers = {"X-Api-Key": operator_value}
    request = Request(
        "http://perdu.com/app/", method=method, headers=[(b"X-City", value)],
        post_params=[["a", "b"]] if method == "POST" else None, referer="http://perdu.com/\u65e5"
    )
    async with AsyncCrawler.with_configuration(config) as crawler:
        await crawler.async_send(request, headers=request.headers)
        await crawler.async_send(request, headers={"x-city": "payload"})

    cities = [
        [value for name, value in call.request.headers.raw if name.lower() == b"x-city"] for call in respx.calls
    ]
    assert cities == [[value], [b"payload"]]
