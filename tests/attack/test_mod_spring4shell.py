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


def make_persister():
    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")
    return persister


@pytest.mark.asyncio
@respx2.mock
async def test_detect_spring4shell():

    persister = make_persister()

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

    persister = make_persister()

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

    persister = make_persister()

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


@pytest.mark.asyncio
@respx2.mock
async def test_spring4shell_attack_preserves_original_post_params():
    """Going through attack() (the real entry point, not _check_spring4shell
    directly) a POST request that already carries real form params must
    keep them in the malicious probe's body instead of being silently
    replaced by the GET params list (what happened before this was fixed:
    the POST branch built its params from request.get_params instead of
    request.post_params, dropping any real POST body entirely).
    """

    persister = make_persister()

    request = Request(
        "http://perdu.com/",
        method="POST",
        post_params=[["real_field", "real_value"]],
    )
    request.path_id = 1
    options = {"timeout": 10, "level": 2}

    # GET is checked first by attack(): make it report not-vulnerable so
    # the POST branch actually runs
    respx2.get("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))
    respx2.post("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))

    crawler_configuration = CrawlerConfiguration(request)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:

        module = ModuleSpring4Shell(crawler, persister, options, crawler_configuration)
        await module.attack(request, None)

    post_calls = [call for call in respx2.calls if call.request.method == "POST"]
    # the first POST is the baseline (original fields, no payload), the
    # second is the actual malicious probe built by _check_spring4shell
    malicious_body = post_calls[-1].request.content.decode()
    assert "real_field=real_value" in malicious_body
    assert "class.module.classLoader" in malicious_body


@pytest.mark.asyncio
@respx2.mock
async def test_spring4shell_post_raw_body_does_not_crash():
    """A POST body that isn't a parseable param list (e.g. JSON or XML)
    must not crash the module: request.post_params then returns the raw
    body string rather than a list, and calling .append() on it directly
    would raise AttributeError. The probe falls back to a standalone form
    body carrying only the payload, same as the module's pre-existing
    behaviour for any POST body shape it can't safely mutate as a list.
    """

    persister = make_persister()

    request = Request(
        "http://perdu.com/",
        method="POST",
        post_params='{"real_field": "real_value"}',
        enctype="application/json",
    )
    request.path_id = 1
    options = {"timeout": 10, "level": 2}

    respx2.post("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))

    crawler_configuration = CrawlerConfiguration(request)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:

        module = ModuleSpring4Shell(crawler, persister, options, crawler_configuration)

        # must not raise AttributeError
        result = await module._check_spring4shell("POST", request, payload)
        assert result is False

    post_calls = [call for call in respx2.calls if call.request.method == "POST"]
    malicious_body = post_calls[-1].request.content.decode()
    assert malicious_body == "class.module.classLoader%5Bwapiti%5D=wapiti"


@pytest.mark.asyncio
@respx2.mock
async def test_spring4shell_baseline_includes_original_fields():
    """If the original POST fields alone make the server answer with a
    different status than a request with no fields at all, the probe must
    not report a false positive: the baseline comparison needs to carry
    those same fields (without the payload), not an empty request.
    """

    persister = make_persister()

    request = Request(
        "http://perdu.com/",
        method="POST",
        post_params=[["real_field", "real_value"]],
    )
    request.path_id = 1
    options = {"timeout": 10, "level": 2}

    def post_responder(req):
        body = req.content.decode()
        if "real_field=real_value" in body and "class.module.classLoader" not in body:
            # the original fields alone already trigger a 500 on this
            # target, unrelated to Spring4Shell
            return HttpxResponse(500)
        if "class.module.classLoader" in body:
            # malicious probe gets the exact same status as the baseline
            return HttpxResponse(500)
        return HttpxResponse(200)

    respx2.get("http://perdu.com/").mock(return_value=HttpxResponse(200, request=request))
    respx2.post("http://perdu.com/").mock(side_effect=post_responder)

    crawler_configuration = CrawlerConfiguration(request)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:

        module = ModuleSpring4Shell(crawler, persister, options, crawler_configuration)

        assert await module._check_spring4shell("POST", request, payload) is False
