from subprocess import Popen
import configparser
import time
import os
import sys
from time import sleep
from asyncio import sleep as Sleep
from unittest.mock import AsyncMock
import xml.etree.ElementTree as ET

import pytest
import respx2
import httpx2

from wapitiCore.attack.attack import Parameter, ParameterSituation
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_exec import ModuleExec


@pytest.fixture(autouse=True)
def run_around_tests():
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    test_directory = os.path.join(base_dir, "..", "tests/data/")

    proc = Popen(["php", "-S", "127.0.0.1:65083", "-a", "-t", test_directory])  # pylint: disable=consider-using-with
    sleep(.5)
    yield
    proc.terminate()


@pytest.mark.asyncio
@respx2.mock
async def test_whole_stuff():
    # Test attacking all kind of parameter without crashing
    respx2.get(url__regex=r"http://perdu\.com/.*").mock(httpx2.Response(200, text="Hello there"))
    respx2.post(url__regex=r"http://perdu\.com/.*").mock(httpx2.Response(200, text="Hello there"))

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

        module = ModuleExec(crawler, persister, options, crawler_configuration)
        module.do_post = True
        for request in all_requests:
            await module.attack(request)

        assert True


@pytest.mark.asyncio
@respx2.mock
async def test_detection():
    respx2.get(url__regex=r"http://perdu\.com/\?vuln=.*env.*").mock(
        return_value=httpx2.Response(200, text="PATH=/bin:/usr/bin\nPWD=/\nHOME=/home/user\nNAME=user\nLOGNAME=user")
    )
    respx2.get(url__regex=r"http://perdu\.com/\?test=.*&vuln=.*").mock(
        return_value=httpx2.Response(200, text="Hello there")
    )

    respx2.get(url__regex=r"http://perdu\.com/\?vuln=.*").mock(
        return_value=httpx2.Response(200, text="Hello there")
    )

    respx2.post(url__regex=r"http://perdu\.com/\?env=foo").mock(
        return_value=httpx2.Response(200, text="PATH=/bin:/usr/bin\nPWD=/\nHOME=/home/user\nNAME=user\nLOGNAME=user")
    )

    respx2.post(url__regex=r"http://perdu\.com/.*").mock(httpx2.Response(200, text="Hello there"))

    persister = AsyncMock()
    all_requests = []

    request = Request("http://perdu.com/?vuln=hello")
    request.path_id = 1
    all_requests.append(request)

    request = Request(
        "http://perdu.com/",
        post_params=[["foo", "bar"]]
    )
    request.path_id = 2
    all_requests.append(request)

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 1}

        module = ModuleExec(crawler, persister, options, crawler_configuration)
        module.do_post = True
        for request in all_requests:
            await module.attack(request)

        assert persister.add_payload.call_count == 1
        assert persister.add_payload.call_args_list[0][1]["module"] == "exec"
        assert persister.add_payload.call_args_list[0][1]["category"] == "Command execution"
        assert persister.add_payload.call_args_list[0][1]["request"].get_params == [["vuln", ";env;"]]


@pytest.mark.asyncio
@respx2.mock
async def test_detection_in_xml_body():
    def soap_service(http_request):
        # Every answer shows that the server could parse the document that it received
        host = ET.fromstring(http_request.content).findtext("{urn:net}host")
        if "env" in host:
            return httpx2.Response(200, text="PATH=/bin:/usr/bin\nPWD=/\nHOME=/home/user\nNAME=user\nLOGNAME=user")
        return httpx2.Response(200, text="Hello there")

    respx2.post("http://perdu.com/ping").mock(side_effect=soap_service)

    persister = AsyncMock()
    body = '<?xml version="1.0"?>\n<n:ping xmlns:n="urn:net" count="1">\n  <n:host>127.0.0.1</n:host>\n</n:ping>'
    request = Request("http://perdu.com/ping", post_params=body, enctype="text/xml; charset=utf-8")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 1}

        module = ModuleExec(crawler, persister, options, crawler_configuration)
        module.do_post = True
        await module.attack(request)

        assert persister.add_payload.call_count == 1
        finding = persister.add_payload.call_args_list[0][1]
        assert finding["category"] == "Command execution"
        assert finding["parameter"] == "n:ping/n:host"
        # Only the value changed in the document, and the payload is escaped in it
        assert finding["request"].post_params == body.replace("127.0.0.1", ";env;")
        assert finding["request"].enctype == "text/xml; charset=utf-8"


@pytest.mark.asyncio
@respx2.mock
async def test_blind_detection():

    def timeout_callback(http_request):
        if "sleep" in str(http_request.url):
            raise httpx2.ReadTimeout("Read timed out", request=http_request)
        return httpx2.Response(200, text="Hello there")

    respx2.get(url__regex=r"http://perdu.com/\?vuln=.*").mock(side_effect=timeout_callback)

    persister = AsyncMock()

    request = Request("http://perdu.com/?vuln=hello")
    request.path_id = 2

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 1, "level": 1}

        module = ModuleExec(crawler, persister, options, crawler_configuration)
        module.do_post = False

        payloads_until_sleep = 0
        for payload_info in module.get_payloads(
                request,
                Parameter(name="vuln", situation=ParameterSituation.QUERY_STRING),
        ):
            if "sleep" in payload_info.payload:
                break
            payloads_until_sleep += 1

        await module.attack(request)

        assert persister.add_payload.call_count == 1
        assert persister.add_payload.call_args_list[0][1]["request"].get_params == [['vuln', 'a`sleep 60`']]
        # We should have all payloads till "sleep" ones
        # then 3 requests for the sleep payload (first then two retries to check random lags)
        # then 1 request to check state of original request
        assert respx2.calls.call_count == payloads_until_sleep + 3 + 1


async def delayed_response():
    await Sleep(6)
    return httpx2.Response(200, text="PATH=/bin:/usr/bin\nPWD=/\nHOME=/home/user\nNAME=user\nLOGNAME=user")


@pytest.mark.asyncio
@respx2.mock
async def test_no_false_positive_content_type_based():
    # In this test, the response is a javascript file that contains "uid=" which can provoke
    # a false positive avoid with content-type check

    respx2.get("http://perdu.com/").mock(
        return_value=
        httpx2.Response(200, text="Hello there")
    )

    respx2.get(url__regex=r"http://perdu\.com/test.js\?test=.*").mock(
        return_value=httpx2.Response(
            200,
            content="/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */ "
                    "return g(a)},guid:1,support:le, uid=1}),\"function\"==typeof Symbol&&"
                    "(ce.fn[Symbol.iterator]=oe[Symbol.iterator])",
            headers={"content-type": "text/javascript"})
    )
    respx2.get(url__regex=r"http://perdu\.com/.*").mock(
        return_value=httpx2.Response(404, text="Not Found")
    )

    persister = AsyncMock()

    request = Request("http://perdu.com/test.js?test=hello")
    request.path_id = 2

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 1, "level": 1}

        module = ModuleExec(crawler, persister, options, crawler_configuration)
        module.do_post = False

        payloads_until_sleep = 0
        for payload_info in module.get_payloads(
                request,
                Parameter(name="vuln", situation=ParameterSituation.QUERY_STRING),
        ):
            if "sleep" in payload_info.payload:
                break
            payloads_until_sleep += 2  # paylaod + reversed_payload

        await module.attack(request)

        assert persister.add_payload.call_count == 0


@pytest.mark.asyncio
@respx2.mock
async def test_detection_alpine_busybox_id():
    # Alpine/busybox: `id` outputs uid=...gid=... without groups= field
    respx2.get(url__regex=r"http://perdu\.com/\?vuln=id").mock(
        return_value=httpx2.Response(200, text="uid=33(www-data) gid=33(www-data)")
    )
    respx2.get(url__regex=r"http://perdu\.com/.*").mock(
        return_value=httpx2.Response(200, text="Hello there")
    )
    respx2.post(url__regex=r"http://perdu\.com/.*").mock(
        return_value=httpx2.Response(200, text="Hello there")
    )

    persister = AsyncMock()

    request = Request("http://perdu.com/?vuln=hello")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 1}

        module = ModuleExec(crawler, persister, options, crawler_configuration)
        module.do_post = False
        await module.attack(request)

        assert persister.add_payload.call_count == 1
        assert persister.add_payload.call_args_list[0][1]["category"] == "Command execution"
        assert persister.add_payload.call_args_list[0][1]["request"].get_params == [["vuln", "id"]]


@pytest.mark.asyncio
@respx2.mock
async def test_no_false_positive_file_extension_based():
    # In this test, the response is a javascript file that contains "uid=" which can provoke
    # a false positive avoid with file extension check

    respx2.get("http://perdu.com/").mock(
        return_value=
        httpx2.Response(200, text="Hello there")
    )

    respx2.get(url__regex=r"http://perdu\.com/test.js\?test=.*").mock(
        return_value=httpx2.Response(
            200,
            content="/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */ "
                    "return g(a)},guid:1,support:le, uid=1}),\"function\"==typeof Symbol&&"
                    "(ce.fn[Symbol.iterator]=oe[Symbol.iterator])")
    )

    respx2.get(url__regex=r"http://perdu\.com/.*").mock(
        return_value=httpx2.Response(404, text="Not Found")
    )

    persister = AsyncMock()

    request = Request("http://perdu.com/test.js?test=hello")
    request.path_id = 2

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 1, "level": 1}

        module = ModuleExec(crawler, persister, options, crawler_configuration)
        module.do_post = False

        payloads_until_sleep = 0
        for payload_info in module.get_payloads(
                request,
                Parameter(name="vuln", situation=ParameterSituation.QUERY_STRING),
        ):
            if "sleep" in payload_info.payload:
                break
            payloads_until_sleep += 2  # paylaod + reversed_payload

        await module.attack(request)

        assert persister.add_payload.call_count == 0


ENV_OUTPUT = "HOSTNAME=web\nPWD=/var/www\nHOME=/root\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n"


def env_rules():
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(os.path.join(ModuleExec.DATA_DIR, "execPayloads.ini"))
    return sorted({
        parser[section]["rules"] for section in parser.sections()
        if "PATH" in parser[section].get("rules", "")
    })


@pytest.mark.parametrize("rule", env_rules())
def test_env_rules(rule):
    output = ENV_OUTPUT.replace("=", "&#x3d;") if "&#x3d;" in rule else ENV_OUTPUT
    assert ModuleExec._match_rule(rule, "<html><body>some text\n" + output + "</body></html>")
    assert not ModuleExec._match_rule(rule, "<html><body>" + output.replace("PWD", "pwd") + "</body></html>")

    # The search was tried from each character of a page without the variables: 8 s for 200 KiB
    start = time.perf_counter()
    assert not ModuleExec._match_rule(rule, "a" * 1024 * 1024)
    assert time.perf_counter() - start < 5
