from unittest.mock import AsyncMock

import httpx2
import respx2
import pytest

from wapitiCore.attack.attack import ParameterSituation
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_ssrf import ModuleSsrf

# pylint: disable=protected-access


@pytest.mark.asyncio
@respx2.mock
async def test_whole_stuff():
    # Test attacking all kind of parameter without crashing
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(200, text="Hello there"))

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

    def get_path_by_id(request_id):
        for req in all_requests:
            if req.path_id == int(request_id):
                return req
        return None

    persister.get_path_by_id.side_effect = get_path_by_id

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleSsrf(crawler, persister, options, crawler_configuration)
        module.do_post = True

        respx2.get("https://wapiti3.ovh/get_ssrf.php?session_id=" + module._session_id).mock(
            return_value=httpx2.Response(
                200,
                json={
                    "3": {
                        "66696c65": [
                            {
                                "date": "2019-08-17T16:52:41+00:00",
                                "url": "https://wapiti3.ovh/ssrf_data/yolo/3/66696c65/31337-0-192.168.2.1.txt",
                                "ip": "192.168.2.1",
                                "method": "GET"
                            }
                        ]
                    }
                }
            )
        )

        for request in all_requests:
            await module.attack(request)

        assert not persister.add_payload.call_count
        # We must trigger finish() normally called by wapiti.py
        await module.finish()

        assert persister.add_payload.call_count
        assert persister.add_payload.call_args_list[0][1]["module"] == "ssrf"
        assert persister.add_payload.call_args_list[0][1]["category"] == "Server Side Request Forgery"
        assert persister.add_payload.call_args_list[0][1]["parameter"] == "file"
        assert persister.add_payload.call_args_list[0][1]["request"].file_params == [
            ['file', ('http://external.url/page', b'<xml>Hello there</xml', 'application/xml')]
        ]


@pytest.mark.asyncio
@respx2.mock
async def test_query_string_injection():
    # Test attacking raw query string (hex-encoded value of QUERY_STRING should appear in payload)
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(200, text="Hello there"))

    persister = AsyncMock()
    all_requests = []

    request = Request("http://perdu.com/")
    request.path_id = 1
    all_requests.append(request)

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleSsrf(crawler, persister, options, crawler_configuration)
        module._session_id = "yolo"
        mutated_request, parameter, payload_info = next(module.mutator.mutate(request, module.get_payloads))
        # Make sure get_payloads will correctly inject the session ID and hex-encoded parameter name in such case
        assert mutated_request.url == (
            "http://perdu.com/?http%3A%2F%2Fwapiti3.ovh%2Fssrf%2Fyolo%2F1%2F51554552595f535452494e47%2F"
        )
        assert parameter.name == ""
        assert parameter.situation == ParameterSituation.QUERY_STRING
        assert payload_info.payload == "http://wapiti3.ovh/ssrf/yolo/1/51554552595f535452494e47/"


@pytest.mark.asyncio
@respx2.mock
async def test_finish_with_missing_request_id():
    # finish() must skip request IDs that no longer resolve to a stored request instead of crashing
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(200, text="Hello there"))

    persister = AsyncMock()

    request = Request("http://perdu.com/?foo=bar")
    request.path_id = 2

    # get_path_by_id returns None for the unknown request_id "999" but the real request for "2"
    def get_path_by_id(request_id):
        if int(request_id) == 2:
            return request
        return None

    persister.get_path_by_id.side_effect = get_path_by_id

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleSsrf(crawler, persister, options, crawler_configuration)
        module.do_post = True

        respx2.get("https://wapiti3.ovh/get_ssrf.php?session_id=" + module._session_id).mock(
            return_value=httpx2.Response(
                200,
                json={
                    # request_id "999" does not exist in persister and must be skipped
                    "999": {
                        "666f6f": [
                            {
                                "date": "2019-08-17T16:52:41+00:00",
                                "url": "https://wapiti3.ovh/ssrf_data/yolo/999/666f6f/31337-0-10.0.0.1.txt",
                                "ip": "10.0.0.1",
                                "method": "GET"
                            }
                        ]
                    },
                    # request_id "2" exists and must still be reported
                    "2": {
                        "666f6f": [
                            {
                                "date": "2019-08-17T16:53:00+00:00",
                                "url": "https://wapiti3.ovh/ssrf_data/yolo/2/666f6f/31337-0-10.0.0.2.txt",
                                "ip": "10.0.0.2",
                                "method": "GET"
                            }
                        ]
                    }
                }
            )
        )

        # Must not raise, must skip the missing ID and report the valid one
        await module.finish()

        assert persister.add_payload.call_count == 1
        assert persister.add_payload.call_args_list[0][1]["parameter"] == "foo"
        assert persister.add_payload.call_args_list[0][1]["category"] == "Server Side Request Forgery"


@pytest.mark.asyncio
@respx2.mock
async def test_timeout_reported_as_resource_consumption():
    # A timed-out injection must be reported once as a resource consumption anomaly
    respx2.route(host="perdu.com").mock(side_effect=httpx2.ReadTimeout("Connection timed out"))

    persister = AsyncMock()

    request = Request("http://perdu.com/?url=http://safe.example.com")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 1}

        module = ModuleSsrf(crawler, persister, options, crawler_configuration)

        await module.attack(request)

        timeout_findings = [
            call for call in persister.add_payload.call_args_list
            if call[1].get("category") == "Resource consumption"
        ]
        assert len(timeout_findings) == 1


@pytest.mark.asyncio
@respx2.mock
async def test_server_error_reported_as_internal_error():
    # A 500 response to an injection must be reported once as an internal error anomaly
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(500, text="Internal Server Error"))

    persister = AsyncMock()

    request = Request("http://perdu.com/?url=http://safe.example.com")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 1}

        module = ModuleSsrf(crawler, persister, options, crawler_configuration)

        await module.attack(request)

        error_findings = [
            call for call in persister.add_payload.call_args_list
            if call[1].get("category") == "Internal Server Error"
        ]
        assert len(error_findings) == 1
