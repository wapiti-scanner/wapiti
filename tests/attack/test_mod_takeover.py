import asyncio
from unittest.mock import AsyncMock, patch

import httpx
import respx
import pytest
import dns
import dns.message
import dns.resolver

from tld.exceptions import TldBadUrl, TldDomainNotFound

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_takeover import (
    ModuleTakeover, TakeoverChecker, _check_nxdomain, _check_shopify_availability, _check_unregistered_domain,
    get_root_domain
)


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
@respx.mock
async def test_ns_takeover():
    respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))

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
@respx.mock
async def test_unregistered_cname():
    # Test attacking all kind of parameter without crashing
    respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))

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
@respx.mock
async def test_github_io_false_positive():
    respx.get("https://victim.com/").mock(
        return_value=httpx.Response(200, text="There isn't a GitHub Pages site here")
    )

    respx.head("https://github.com/falsepositive").mock(
        return_value=httpx.Response(200, text="I'm registered")
    )

    takeover = TakeoverChecker()
    assert not await takeover.check("victim.com", "falsepositive.github.io")


@pytest.mark.asyncio
@respx.mock
async def test_github_io_true_positive():
    respx.get("https://victim.com/").mock(
        return_value=httpx.Response(200, text="There isn't a GitHub Pages site here")
    )

    respx.head("https://github.com/truepositive").mock(
        return_value=httpx.Response(404, text="No such user")
    )

    takeover = TakeoverChecker()
    assert await takeover.check("victim.com", "truepositive.github.io")


@pytest.mark.asyncio
@respx.mock
async def test_myshopify_false_positive():
    respx.get("https://victim.com/").mock(
        return_value=httpx.Response(200, text="Sorry, this shop is currently unavailable")
    )

    myshopify_api_url = (
        "https://app.shopify.com/services/signup/check_availability.json?"
        "shop_name=falsepositive&email=test@example.com"
    )
    respx.get(myshopify_api_url).mock(
        return_value=httpx.Response(200, json={"status": "unavailable"})
    )

    takeover = TakeoverChecker()
    assert not await takeover.check("victim.com", "falsepositive.myshopify.com")


@pytest.mark.asyncio
@respx.mock
async def test_myshopify_true_positive():
    respx.get("https://victim.com/").mock(
        return_value=httpx.Response(200, text="Sorry, this shop is currently unavailable")
    )

    myshopify_api_url = (
        "https://app.shopify.com/services/signup/check_availability.json?"
        "shop_name=falsepositive&email=test@example.com"
    )
    respx.get(myshopify_api_url).mock(
        return_value=httpx.Response(200, json={"status": "available"})
    )

    takeover = TakeoverChecker()
    assert await takeover.check("victim.com", "falsepositive.myshopify.com")



@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(429, text="<html>Too many requests</html>"),
        httpx.Response(200, json=["available"]),
        httpx.Response(200, json={"other": "available"}),
    ],
    ids=["html", "list", "no_status"],
)
@pytest.mark.asyncio
@respx.mock
async def test_shopify_unexpected_answer(response):
    respx.get(url__startswith="https://app.shopify.com/services/signup/check_availability.json").mock(
        return_value=response
    )
    async with httpx.AsyncClient() as client:
        assert await _check_shopify_availability("myshop", client) is False


@pytest.mark.parametrize(
    "error, expected",
    [
        (dns.resolver.NXDOMAIN(), True),
        (dns.resolver.NoAnswer(), False),
        (dns.resolver.NoNameservers(), False),
        (dns.resolver.LifetimeTimeout(timeout=5, errors=[]), False),
        (dns.resolver.NoResolverConfiguration(), False),
    ],
    ids=lambda value: type(value).__name__ if isinstance(value, Exception) else "",
)
@pytest.mark.parametrize("check", [_check_nxdomain, _check_unregistered_domain])
@pytest.mark.asyncio
async def test_dns_errors(check, error, expected):
    with patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.resolve", side_effect=error):
        assert await check("perdu.com") is expected


@pytest.mark.parametrize("domain", ["a..perdu.com", "a" * 64 + ".perdu.com", "\\300.perdu.com", "xn--zz--.\udcff.com"])
@pytest.mark.asyncio
async def test_invalid_dns_names(domain):
    # Rejected by dnspython before any request
    assert await _check_nxdomain(domain) is False


@pytest.mark.parametrize("error", [asyncio.CancelledError(), AttributeError("bug")])
@pytest.mark.parametrize("check", [_check_nxdomain, _check_unregistered_domain])
@pytest.mark.asyncio
async def test_other_errors_are_not_hidden(check, error):
    # A cancelled check (Ctrl+C, --max-attack-time) used to be seen as a DNS answer
    with patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.resolve", side_effect=error):
        with pytest.raises(type(error)):
            await check("perdu.com")


@pytest.mark.parametrize("domain", ["a[b.evil.com", "a]b.evil.com", "[x].evil.com", "a\u2100b.evil.com"])
@pytest.mark.asyncio
async def test_root_domain_of_invalid_names(domain):
    with pytest.raises(TldBadUrl):
        get_root_domain(domain)

    assert await _check_unregistered_domain(domain) is False


@pytest.mark.asyncio
async def test_root_domain_with_unknown_tld():
    with pytest.raises(TldDomainNotFound):
        get_root_domain("www.evil.unknowntld")

    assert await _check_unregistered_domain("www.evil.unknowntld") is False


@pytest.mark.asyncio
@respx.mock
async def test_invalid_records_do_not_stop_the_module(caplog):
    """The records are controlled by the target: a malformed one must not hide the vulnerable ones."""
    respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))

    async def resolve(qname, rdtype, **kwargs):  # pylint: disable=unused-argument
        if qname.startswith("supercalifragilisticexpialidocious."):
            return []
        if rdtype == "NS":
            return [
                dns.name.Name([b"n[s", b"evil", b"com", b""]),
                dns.name.from_text("unregistered-ns.com"),
            ]
        if rdtype == "CNAME" and qname.startswith("admin."):
            return [
                dns.name.Name([b"a[b", b"evil", b"com", b""]),
                dns.name.from_text("unregistered.com"),
            ]
        raise dns.resolver.NXDOMAIN("Yolo")

    persister = AsyncMock()
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    with (
        patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.resolve", side_effect=resolve),
        patch("wapitiCore.attack.mod_takeover.dns.asyncresolver.Resolver.resolve", side_effect=resolve),
    ):
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            module = ModuleTakeover(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
            request = Request("http://perdu.com/")
            request.path_id = 1
            await module.attack(request)

    assert "a[b.evil.com is not a valid domain name" in caplog.text
    assert "NS domain n[s.evil.com is not a valid domain name" in caplog.text
    assert sorted(call[1]["info"] for call in persister.add_payload.call_args_list) == [
        "CNAME admin.perdu.com to unregistered.com seems vulnerable to takeover",
        "NS record for perdu.com pointing to unregistered-ns.com seems vulnerable to takeover",
    ]
