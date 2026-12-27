from unittest.mock import AsyncMock, patch

import httpx2
import respx2
import pytest
import dns
import dns.message
import dns.resolver

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_takeover import ModuleTakeover, TakeoverChecker, _check_shopify_availability


CNAME_TEMPLATE = """id 5395
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
{qname}. IN CNAME
;ANSWER
{qname}. 3035 IN CNAME {cname}.
;AUTHORITY
;ADDITIONAL"""


NS_TEMPLATE = """id 5395
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
{qname}. IN NS
;ANSWER
{qname}. 3035 IN NS {ns_name}.
;AUTHORITY
;ADDITIONAL"""


def make_cname_answer(qname, cname):
    message = dns.message.from_text(CNAME_TEMPLATE.format(qname=qname, cname=cname))
    qname = dns.name.from_text(qname)
    answer = dns.resolver.Answer(qname, dns.rdatatype.A, dns.rdataclass.IN, message)
    return answer


def make_ns_answer(qname, ns_name):
    message = dns.message.from_text(NS_TEMPLATE.format(qname=qname, ns_name=ns_name))
    qname = dns.name.from_text(qname)
    answer = dns.resolver.Answer(qname, dns.rdatatype.NS, dns.rdataclass.IN, message)
    return answer


@pytest.mark.asyncio
@respx2.mock
async def test_ns_takeover():
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(200, text="Hello there"))

    async def resolve(qname, rdtype, **kwargs):  # pylint: disable=unused-argument
        if rdtype == "CNAME":
            # No CNAMEs for this test, which is a common scenario
            return []
        if qname == "perdu.com" and rdtype == "NS":
            return make_ns_answer("perdu.com", "unregistered-ns.com")

        raise dns.resolver.NXDOMAIN("Yolo")

    with patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.resolve") as mocked_resolve_:
        with patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.Resolver.resolve") as mocked_resolve:
            mocked_resolve.side_effect = resolve
            mocked_resolve_.side_effect = resolve
            persister = AsyncMock()
            all_requests = []

            request = Request("http://perdu.com/")
            request.path_id = 1
            all_requests.append(request)

            crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
            async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
                options = {"timeout": 10, "level": 2}
                module = ModuleTakeover(crawler, persister, options, crawler_configuration)

                # The NS takeover check happens on the root domain, not on a path
                await module.attack(request)

                # Assert that a finding was added and that it is of the new NSTakeoverFinding class
                # This assertion ensures the correct finding class is used
                assert persister.add_payload.call_count == 1
                assert persister.add_payload.call_args_list[0][1]["category"] == "NS takeover"
                assert persister.add_payload.call_args_list[0][1]["info"] == (
                    "NS record for perdu.com pointing to unregistered-ns.com seems vulnerable to takeover"
                )


@pytest.mark.asyncio
@respx2.mock
async def test_unregistered_cname():
    # Test attacking all kind of parameter without crashing
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(200, text="Hello there"))

    async def resolve(qname, rdtype, **kwargs):  # pylint: disable=unused-argument
        if qname.startswith("supercalifragilisticexpialidocious."):
            # No wildcard responses
            return []
        if qname.startswith("admin.") and rdtype == "CNAME":
            return make_cname_answer("perdu.com", "unregistered.com")

        raise dns.resolver.NXDOMAIN("Yolo")

    with patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.resolve") as mocked_resolve_:
        with patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.Resolver.resolve") as mocked_resolve:
            mocked_resolve.side_effect = resolve
            mocked_resolve_.side_effect = resolve
            persister = AsyncMock()
            all_requests = []

            request = Request("http://perdu.com/")
            request.path_id = 1
            all_requests.append(request)

            crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
            async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
                options = {"timeout": 10, "level": 2}

                module = ModuleTakeover(crawler, persister, options, crawler_configuration)

                for request in all_requests:
                    await module.attack(request)

                assert persister.add_payload.call_args_list[0][1]["request"].hostname == "admin.perdu.com"
                assert "unregistered.com" in persister.add_payload.call_args_list[0][1]["info"]


@pytest.mark.asyncio
@respx2.mock
async def test_github_io_false_positive():
    respx2.get("https://victim.com/").mock(
        return_value=httpx2.Response(200, text="There isn't a GitHub Pages site here")
    )

    respx2.head("https://github.com/falsepositive").mock(
        return_value=httpx2.Response(200, text="I'm registered")
    )

    takeover = TakeoverChecker()
    assert not await takeover.check("victim.com", "falsepositive.github.io")


@pytest.mark.asyncio
@respx2.mock
async def test_github_io_true_positive():
    respx2.get("https://victim.com/").mock(
        return_value=httpx2.Response(200, text="There isn't a GitHub Pages site here")
    )

    respx2.head("https://github.com/truepositive").mock(
        return_value=httpx2.Response(404, text="No such user")
    )

    takeover = TakeoverChecker()
    assert await takeover.check("victim.com", "truepositive.github.io")


@pytest.mark.asyncio
@respx2.mock
async def test_myshopify_false_positive():
    respx2.get("https://victim.com/").mock(
        return_value=httpx2.Response(200, text="Sorry, this shop is currently unavailable")
    )

    myshopify_api_url = (
        "https://app.shopify.com/services/signup/check_availability.json?"
        "shop_name=falsepositive&email=test@example.com"
    )
    respx2.get(myshopify_api_url).mock(
        return_value=httpx2.Response(200, json={"status": "unavailable"})
    )

    takeover = TakeoverChecker()
    assert not await takeover.check("victim.com", "falsepositive.myshopify.com")


@pytest.mark.asyncio
@respx2.mock
async def test_myshopify_true_positive():
    respx2.get("https://victim.com/").mock(
        return_value=httpx2.Response(200, text="Sorry, this shop is currently unavailable")
    )

    myshopify_api_url = (
        "https://app.shopify.com/services/signup/check_availability.json?"
        "shop_name=falsepositive&email=test@example.com"
    )
    respx2.get(myshopify_api_url).mock(
        return_value=httpx2.Response(200, json={"status": "available"})
    )

    takeover = TakeoverChecker()
    assert await takeover.check("victim.com", "falsepositive.myshopify.com")



@pytest.mark.parametrize(
    "response",
    [
        httpx2.Response(429, text="<html>Too many requests</html>"),
        httpx2.Response(200, json=["available"]),
        httpx2.Response(200, json={"other": "available"}),
    ],
    ids=["html", "list", "no_status"],
)
@pytest.mark.asyncio
@respx2.mock
async def test_shopify_unexpected_answer(response):
    respx2.get(url__startswith="https://app.shopify.com/services/signup/check_availability.json").mock(
        return_value=response
    )
    async with httpx2.AsyncClient() as client:
        assert await _check_shopify_availability("myshop", client) is False
