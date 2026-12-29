from subprocess import Popen
import os
import sys
from time import sleep
from unittest.mock import AsyncMock

import pytest
import httpx
import respx

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_redirect import ModuleRedirect


@pytest.fixture(autouse=True)
def run_around_tests():
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    test_directory = os.path.join(base_dir, "..", "tests/data/")

    proc = Popen(["php", "-S", "127.0.0.1:65080", "-a", "-t", test_directory])  # pylint: disable=consider-using-with
    sleep(.5)
    yield
    proc.terminate()


@pytest.mark.asyncio
async def test_redirect_detection():
    persister = AsyncMock()
    request = Request("http://127.0.0.1:65080/open_redirect.php?yolo=nawak&url=toto")
    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:65080/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleRedirect(crawler, persister, options, crawler_configuration)
        await module.attack(request)

        assert persister.add_payload.call_args_list[0][1]["module"] == "redirect"
        assert persister.add_payload.call_args_list[0][1]["category"] == "Open Redirect"
        assert persister.add_payload.call_args_list[0][1]["request"].get_params == [
            ['yolo', 'nawak'],
            ['url', 'https://openbugbounty.org/']
        ]


@pytest.mark.asyncio
async def test_redirect_detection_no_url():
    persister = AsyncMock()
    request = Request("http://127.0.0.1:65080/open_redirect_nourl.php?url=toto")
    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:65080/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleRedirect(crawler, persister, options, crawler_configuration)
        await module.attack(request)

        assert persister.add_payload.call_args_list[0][1]["module"] == "redirect"
        assert persister.add_payload.call_args_list[0][1]["category"] == "Open Redirect"
        assert persister.add_payload.call_args_list[0][1]["request"].get_params == [
            ['url', '//openbugbounty.org/']
        ]


@pytest.mark.asyncio
@pytest.mark.parametrize("location,reported", [
    # Extra slashes: browsers still read openbugbounty.org as the host
    ("///openbugbounty.org/", True),
])
@respx.mock
async def test_redirect_location_slashes(location, reported):
    respx.route(url__regex=r"http://perdu.com/.*").mock(
        return_value=httpx.Response(302, headers={"Location": location})
    )

    persister = AsyncMock()
    request = Request("http://perdu.com/?url=toto")
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleRedirect(crawler, persister, options, crawler_configuration)
        await module.attack(request)

        assert bool(persister.add_payload.call_args_list) is reported
        if reported:
            assert persister.add_payload.call_args_list[0][1]["category"] == "Open Redirect"


@pytest.mark.asyncio
@pytest.mark.parametrize("url,message", [
    ("http://perdu.com/?url=toto", "Open Redirect in http://perdu.com/ via injection in the parameter url"),
    ("http://perdu.com/page.php", "Open Redirect in http://perdu.com/page.php via injection in the query string"),
])
@respx.mock
async def test_redirect_injection_point_in_output(url, message, caplog):
    respx.route(url__regex=r"http://perdu.com/.*").mock(
        return_value=httpx.Response(302, headers={"Location": "https://openbugbounty.org/"})
    )

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleRedirect(crawler, AsyncMock(), {"timeout": 10, "level": 2}, crawler_configuration)
        with caplog.at_level("INFO", logger="wapiti"):
            await module.attack(Request(url))

    messages = {record.getMessage() for record in caplog.records if "via injection" in record.getMessage()}
    assert messages == {message}


@pytest.mark.asyncio
@respx.mock
async def test_meta_refresh_same_scheme_without_slashes_is_relative():
    # The scheme of the page with fewer than two slashes: what follows is a
    # path on the scanned host, not a redirect to openbugbounty.org. A meta
    # refresh is used because httpx rejects such a Location header before
    # our code reads it, so a header test could not fail.
    respx.route(url__regex=r"http://perdu.com/.*").mock(
        return_value=httpx.Response(
            200,
            text='<meta http-equiv="refresh" content="0; url=http:https://openbugbounty.org/">',
            headers={"Content-Type": "text/html"},
        )
    )

    persister = AsyncMock()
    request = Request("http://perdu.com/?url=toto")
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleRedirect(crawler, persister, options, crawler_configuration)
        await module.attack(request)

        assert not persister.add_payload.call_args_list


@pytest.mark.asyncio
@pytest.mark.parametrize("content,reported", [
    # "url=" is optional: browsers leave the site
    ("0;{payload}", True),
    # Browsers stay on the site, the payload is only a parameter of the login page
    ("0; /login?url={payload}", False),
])
@respx.mock
async def test_meta_refresh_without_url_prefix(content, reported):
    def reflect(request):
        target = content.format(payload=request.url.params["url"])
        return httpx.Response(200, html=f'<meta http-equiv="refresh" content="{target}">')

    respx.route(url__regex=r"http://perdu.com/.*").mock(side_effect=reflect)

    persister = AsyncMock()
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleRedirect(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        await module.attack(Request("http://perdu.com/?url=toto"))

    assert bool(persister.add_payload.call_args_list) is reported


@pytest.mark.asyncio
@respx.mock
async def test_whole_stuff():
    # Test attacking all kind of parameter without crashing
    respx.route(url__regex=r"http://perdu.com/.*").mock(return_value=httpx.Response(200, text="Hello there"))

    persister = AsyncMock()
    all_requests = []

    request = Request("http://perdu.com/")
    request.path_id = 1
    all_requests.append(request)

    request = Request("http://perdu.com/?foo=bar")
    request.path_id = 2
    all_requests.append(request)

    request = Request(
        "http://perdu.com/?foo=bar",
        post_params=[["a", "b"]],
        file_params=[["file", ("calendar.xml", b"<xml>Hello there</xml", "application/xml")]]
    )
    request.path_id = 3
    all_requests.append(request)

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleRedirect(crawler, persister, options, crawler_configuration)
        module.do_post = True
        for request in all_requests:
            await module.attack(request)

        assert True
