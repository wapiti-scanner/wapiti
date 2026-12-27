from unittest.mock import AsyncMock

import httpx2
import respx2
import pytest

from wapitiCore.net import Request, Response
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.attack.mod_backup import ModuleBackup


@pytest.mark.asyncio
@respx2.mock
async def test_whole_stuff():
    # Test attacking all kind of parameter without crashing
    respx2.get("http://perdu.com/config.php.bak").mock(return_value=httpx2.Response(200, text="password = 123456"))
    respx2.get("http://perdu.com/config.php").mock(return_value=httpx2.Response(200, text="Hello there"))
    respx2.get(url__startswith="http://perdu.com/").mock(return_value=httpx2.Response(404))

    persister = AsyncMock()

    request = Request("http://perdu.com/config.php")
    request.path_id = 1
    response = Response(
        httpx2.Response(
            status_code=200,
            headers={"content-type": "text/html"},
        ),
        url="http://perdu.com/config.php"
    )

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleBackup(crawler, persister, options, crawler_configuration)
        module.do_get = True
        await module.attack(request, response)

        assert persister.add_payload.call_args_list[0][1]["module"] == "backup"
        assert persister.add_payload.call_args_list[0][1]["payload_type"] == "vulnerability"
        assert persister.add_payload.call_args_list[0][1]["request"].url == "http://perdu.com/config.php.bak"


@pytest.mark.asyncio
@respx2.mock
async def test_only_the_file_name_is_replaced():
    # The file name also appears in the host, the port and a directory
    respx2.get("http://512.perdu.com:512/512/512.bak").mock(return_value=httpx2.Response(200, text="password = 123456"))
    respx2.get("http://512.perdu.com:512/512/512").mock(return_value=httpx2.Response(200, text="Hello there"))
    respx2.get(url__startswith="http://512.perdu.com:512/512/").mock(return_value=httpx2.Response(404))

    persister = AsyncMock()

    request = Request("http://512.perdu.com:512/512/512")
    request.path_id = 1
    response = Response(
        httpx2.Response(status_code=200, headers={"content-type": "text/html"}),
        url="http://512.perdu.com:512/512/512"
    )

    crawler_configuration = CrawlerConfiguration(Request("http://512.perdu.com:512/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleBackup(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        module.do_get = True
        await module.attack(request, response)

    # Every request stayed in the directory of the file (respx2 refuses any other URL)
    assert all(call.request.url.path.startswith("/512/") for call in respx2.calls)
    assert persister.add_payload.call_args_list[0][1]["request"].url == "http://512.perdu.com:512/512/512.bak"


@pytest.mark.asyncio
@respx2.mock
async def test_false_positive():
    respx2.get("http://perdu.com/config.php").mock(return_value=httpx2.Response(200, text="Hello there"))
    respx2.get(url__startswith="http://perdu.com/").mock(return_value=httpx2.Response(200, text="Default webpage"))

    persister = AsyncMock()

    request = Request("http://perdu.com/config.php")
    request.path_id = 1
    response = Response(
        httpx2.Response(
            status_code=200,
            headers={"content-type": "text/html"},
        ),
        url="http://perdu.com/config.php"
    )

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleBackup(crawler, persister, options, crawler_configuration)
        module.do_get = True
        assert not await module.must_attack(request, response)


@pytest.mark.asyncio
@respx2.mock
async def test_attack_request_error_on_original_fetch():
    """When the initial fetch of the page raises RequestError, network_errors is incremented and we return."""
    respx2.get("http://perdu.com/config.php").mock(side_effect=httpx2.RequestError("error"))
    respx2.get(url__startswith="http://perdu.com/").mock(return_value=httpx2.Response(404))

    persister = AsyncMock()
    request = Request("http://perdu.com/config.php")
    request.path_id = 1
    response = Response(
        httpx2.Response(
            status_code=200,
            headers={"content-type": "text/html"},
        ),
        url="http://perdu.com/config.php"
    )

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}
        module = ModuleBackup(crawler, persister, options, crawler_configuration)
        module.do_get = True
        await module.attack(request, response)

    assert module.network_errors == 1
    persister.add_payload.assert_not_called()


@pytest.mark.asyncio
@respx2.mock
async def test_attack_request_error_in_gathered_responses():
    """When one of the backup URL requests raises RequestError, network_errors is incremented and we continue."""
    respx2.get("http://perdu.com/config.php").mock(return_value=httpx2.Response(200, text="Hello there"))
    respx2.get("http://perdu.com/config.php.bak").mock(side_effect=httpx2.RequestError("error"))
    respx2.get(url__startswith="http://perdu.com/").mock(return_value=httpx2.Response(404))

    persister = AsyncMock()
    request = Request("http://perdu.com/config.php")
    request.path_id = 1
    response = Response(
        httpx2.Response(
            status_code=200,
            headers={"content-type": "text/html"},
        ),
        url="http://perdu.com/config.php"
    )

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}
        module = ModuleBackup(crawler, persister, options, crawler_configuration)
        module.do_get = True
        await module.attack(request, response)

    assert module.network_errors == 1
    persister.add_payload.assert_not_called()


@pytest.mark.asyncio
@respx2.mock
async def test_attack_skip_when_response_too_similar():
    """When a backup URL returns content too similar to the original page, we skip it."""
    same_content = "Same content"
    respx2.get("http://perdu.com/config.php").mock(return_value=httpx2.Response(200, text=same_content))
    respx2.get("http://perdu.com/config.php.bak").mock(return_value=httpx2.Response(200, text=same_content))
    respx2.get(url__startswith="http://perdu.com/").mock(return_value=httpx2.Response(404))

    persister = AsyncMock()
    request = Request("http://perdu.com/config.php")
    request.path_id = 1
    response = Response(
        httpx2.Response(
            status_code=200,
            headers={"content-type": "text/html"},
        ),
        url="http://perdu.com/config.php"
    )

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}
        module = ModuleBackup(crawler, persister, options, crawler_configuration)
        module.do_get = True
        await module.attack(request, response)

    persister.add_payload.assert_not_called()


@pytest.mark.asyncio
@respx2.mock
@pytest.mark.parametrize("url, expected", [
    ("http://perdu.com/a//b.php", "http://perdu.com/a//b.php.bak"),
    ("http://perdu.com//b.php", "http://perdu.com//b.php.bak"),
    ("http://perdu.com/a/b.php;x=1", "http://perdu.com/a/b.php.bak;x=1"),
    ("http://perdu.com/a/b%20c.php", "http://perdu.com/a/b%20c.php.bak"),
])
async def test_rest_of_the_path_is_kept(url, expected):
    def backup_found(request):
        # Compare the raw target: respx2 URL patterns don't keep a double slash at the start of the path
        found = str(request.url).startswith("http://perdu.com/") and request.url.raw_path.decode() == expected[16:]
        return httpx2.Response(200, text="<?php $password = \"s3cr3t\";") if found else httpx2.Response(404, text="nope")

    respx2.route().mock(side_effect=backup_found)

    persister = AsyncMock()
    request = Request(url)
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleBackup(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        module.do_get = True
        await module.attack(request, Response(httpx2.Response(200, text="page"), url=url))

    assert persister.add_payload.call_count == 1
    assert persister.add_payload.call_args_list[0][1]["request"].url == expected
