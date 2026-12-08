import asyncio
import os
from unittest.mock import AsyncMock
from httpx2 import Response as HttpxResponse

import pytest
import respx2

from wapitiCore.attack.mod_spring4shell import ModuleSpring4Shell
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request

# pylint: disable=protected-access

payload = "class.module.classLoader[wapiti]=wapiti"

@pytest.mark.asyncio
@respx2.mock
async def test_detect_spring4shell():

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1
    options = {"timeout": 10, "level": 2}

    respx2.get("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))
    respx2.post("http://perdu.com/").mock(return_value=HttpxResponse(500, request=request))

    crawler_configuration = CrawlerConfiguration(request)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:

        module = ModuleSpring4Shell(crawler, persister, options, crawler_configuration)

        assert await module._check_spring4shell("GET", request, payload) is False

        future_url_vulnerability = asyncio.Future()
        future_url_vulnerability.set_result(None)

        assert await module._attack_spring4shell_url(request) is None



@pytest.mark.asyncio
@respx2.mock
async def test_detect_spring4shell_get():

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1
    options = {"timeout": 10, "level": 2}

    respx2.get("http://perdu.com/?class.module.classLoader[wapiti]=wapiti").mock(
        return_value=HttpxResponse(500, request=request)
    )
    respx2.post("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))
    respx2.get("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))

    crawler_configuration = CrawlerConfiguration(request)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:

        module = ModuleSpring4Shell(crawler, persister, options, crawler_configuration)

        assert await module._check_spring4shell("GET", request, payload) is True
        assert await module._check_spring4shell("POST", request, payload) is False

@pytest.mark.asyncio
@respx2.mock
async def test_no_spring4shell():

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1
    options = {"timeout": 10, "level": 2}

    respx2.get("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))
    respx2.post("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))

    crawler_configuration = CrawlerConfiguration(request)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:

        module = ModuleSpring4Shell(crawler, persister, options, crawler_configuration)

        assert await module._check_spring4shell("GET", request, payload) is False
        assert await module._check_spring4shell("POST", request, payload) is False
