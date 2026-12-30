"""--max-same-name: how many parameters sharing the same name are attacked, in the mutators and in each module."""
from unittest.mock import AsyncMock, patch
from urllib.parse import parse_qsl

import httpx
import pytest
import respx

from wapitiCore.attack.attack import Mutator, XXEUploadMutator
from wapitiCore.attack.mod_crlf import ModuleCrlf
from wapitiCore.attack.mod_exec import ModuleExec
from wapitiCore.attack.mod_file import ModuleFile
from wapitiCore.attack.mod_ldap import ModuleLdap
from wapitiCore.attack.mod_log4shell import ModuleLog4Shell
from wapitiCore.attack.mod_permanentxss import ModulePermanentxss
from wapitiCore.attack.mod_redirect import ModuleRedirect
from wapitiCore.attack.mod_sql import ModuleSql
from wapitiCore.attack.mod_ssrf import ModuleSsrf
from wapitiCore.attack.mod_timesql import ModuleTimesql
from wapitiCore.attack.mod_upload import ModuleUpload, UploadMutator
from wapitiCore.attack.mod_xss import ModuleXss
from wapitiCore.attack.mod_xxe import ModuleXxe
from wapitiCore.model import str_to_payloadinfo
from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.crawler import AsyncCrawler

# pylint: disable=protected-access

VALUES = ["v0", "v1", "v2", "v3"]
URL = "http://perdu.com/?" + "&".join(f"t={value}" for value in VALUES)
# Positions attacked among the four parameters named "t", by value of the option
LIMITS = [({}, {0, 3}), ({"max_same_name": 1}, {3}), ({"max_same_name": 3}, {0, 1, 3}),
          ({"max_same_name": 0}, {0, 1, 2, 3})]


def changed_positions(params) -> set:
    return {i for i, (name, value) in enumerate(params) if name == "t" and value != VALUES[i]}


@pytest.mark.parametrize("arguments, expected", LIMITS)
@pytest.mark.parametrize("situation", ["get", "post"])
def test_mutator(arguments, expected, situation):
    params = [["t", value] for value in VALUES] + [["other", "x"]]
    request = Request("http://perdu.com/", method=situation.upper(), **{f"{situation}_params": params})

    mutated = [
        getattr(evil_request, f"{situation}_params")
        for evil_request, __, __ in Mutator(**arguments).mutate(request, str_to_payloadinfo(["INJECTED"]))
    ]

    # Every parameter is still sent, and the parameters with another name are attacked as before
    assert all(len(evil_params) == 5 for evil_params in mutated)
    assert [evil_params for evil_params in mutated if evil_params[4][1] == "INJECTED"] == [
        params[:4] + [["other", "INJECTED"]]
    ]
    assert set().union(*(changed_positions(evil_params) for evil_params in mutated)) == expected
    assert len(mutated) == len(expected) + 1


def test_same_name_in_query_string_and_body():
    """The limit applies to the query string and to the body separately: the server reads them separately too."""
    request = Request("http://perdu.com/?t=a", method="POST", post_params=[["t", "b"], ["t", "c"]])
    assert len(list(Mutator().mutate(request, str_to_payloadinfo(["INJECTED"])))) == 3


def test_number_of_requests_on_a_long_list():
    request = Request(
        "http://perdu.com/", method="POST", post_params=[["q", "x"]] + [["ids[]", str(i)] for i in range(100)]
    )
    payloads = str_to_payloadinfo([f"payload{i}" for i in range(10)])
    assert len(list(Mutator().mutate(request, payloads))) == 30
    assert len(list(Mutator(max_same_name=0).mutate(request, payloads))) == 1010


@pytest.mark.parametrize("arguments, expected", LIMITS)
@pytest.mark.parametrize("mutator_class", [Mutator, UploadMutator, XXEUploadMutator])
def test_files(mutator_class, arguments, expected):
    file_params = [["t", (value, b"content", "text/plain")] for value in VALUES]
    request = Request("http://perdu.com/", method="POST", file_params=file_params)
    payloads = [] if mutator_class is UploadMutator else [str_to_payloadinfo(["INJECTED"])]

    attacked = set()
    for evil_request, __, __ in mutator_class(**arguments).mutate(request, *payloads):
        attacked |= {i for i, (__, value) in enumerate(evil_request.file_params) if value[0] != VALUES[i]}
    assert attacked == expected


async def attacked_positions(module_class, options: dict, action) -> set:
    """Positions of the parameters changed in the requests sent while action(module) runs."""
    attacked = set()

    def echo(request):
        params = parse_qsl(request.url.query.decode(), keep_blank_values=True)
        attacked.update(changed_positions(params))
        return httpx.Response(200, text="<html><body>" + " ".join(value for __, value in params) + "</body></html>")

    respx.route(host="perdu.com").mock(side_effect=echo)
    configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(configuration) as crawler:
        module = module_class(crawler, AsyncMock(), {"timeout": 1, "level": 1, **options}, configuration)
        await action(module)
    return attacked


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("options, expected", LIMITS)
@pytest.mark.parametrize(
    "module_class",
    [
        ModuleCrlf, ModuleExec, ModuleFile, ModuleLdap, ModuleRedirect, ModuleSql, ModuleSsrf, ModuleTimesql, ModuleXss,
        ModuleXxe
    ]
)
async def test_modules(module_class, options, expected):
    async def attack(module):
        await module.attack(Request(URL))

    assert await attacked_positions(module_class, options, attack) == expected


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("options, expected", LIMITS)
async def test_sql_boolean_and_xss_exploit(options, expected):
    """These steps use a mutator of their own."""
    async def boolean(module):
        await module.boolean_based_attack(Request(URL), set())

    async def exploit(module):
        await module.attempt_exploit("G", str_to_payloadinfo(["INJECTED"]), Request(URL), "t", "taint")

    async def stored_exploit(module):
        await module.attempt_exploit(
            "G", str_to_payloadinfo(["INJECTED"]), Request(URL), "t", "taint", Request("http://perdu.com/output")
        )

    # The page has to stay the same for the boolean attack to start: the echo of the parameters does
    assert await attacked_positions(ModuleSql, options, boolean) == expected
    assert await attacked_positions(ModuleXss, options, exploit) == expected
    assert await attacked_positions(ModulePermanentxss, options, stored_exploit) == expected


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("options, expected", LIMITS)
async def test_log4shell(options, expected):
    """This module goes through the parameters without a mutator."""
    async def attack(module):
        module.persister.get_root_url.return_value = "http://perdu.com/"
        with patch.object(module, "_verify_dns", AsyncMock(return_value=False)):
            await module.attack(Request(URL))

    with patch("wapitiCore.attack.mod_log4shell.socket.gethostbyname", return_value="127.0.0.1"):
        assert await attacked_positions(ModuleLog4Shell, options, attack) == expected


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("options, expected", LIMITS)
@pytest.mark.parametrize("module_class", [ModuleUpload, ModuleXxe])
async def test_upload_modules(module_class, options, expected):
    route = respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))
    configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    request = Request(
        "http://perdu.com/", method="POST", file_params=[["t", (value, b"content", "text/plain")] for value in VALUES]
    )
    async with AsyncCrawler.with_configuration(configuration) as crawler:
        module = module_class(crawler, AsyncMock(), {"timeout": 1, "level": 1, **options}, configuration)
        module.do_post = True
        await module.attack(request)

    # The xxe module also sends requests without any file
    bodies = [call.request.content for call in route.calls if b"filename=" in call.request.content]
    assert bodies
    attacked = {
        i for i, value in enumerate(VALUES) if any(f'filename="{value}"'.encode() not in body for body in bodies)
    }
    assert attacked == expected


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("max_same_name, reported", [(1, 3), (2, 0), (0, 0)])
@pytest.mark.parametrize("module_class", [ModuleSsrf, ModuleXxe])
async def test_reported_request_was_sent(module_class, max_same_name, reported):
    """The request rebuilt for the report of an out-of-band finding must be one of those that were sent."""
    request = Request(URL)
    request.path_id = 7
    persister = AsyncMock()
    persister.get_path_by_id.return_value = request
    respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))
    configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    options = {"timeout": 1, "level": 1, "max_same_name": max_same_name}

    async with AsyncCrawler.with_configuration(configuration) as crawler:
        module = module_class(crawler, persister, options, configuration)
        await module.attack(request)
        respx.route(host="wapiti3.ovh").mock(return_value=httpx.Response(200, json={"7": {"74": [{
            "date": "2019-08-17T16:52:41+00:00", "url": "https://wapiti3.ovh/x.txt", "ip": "192.168.2.1",
            "method": "GET", "size": 999, "payload": "linux2"
        }]}}))
        await module.finish()

    assert persister.add_payload.call_count == 1
    assert changed_positions(persister.add_payload.call_args[1]["request"].get_params) == {reported}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("max_same_name, reported", [(1, 3), (2, 0), (0, 0)])
async def test_reported_upload_was_sent(max_same_name, reported):
    """Same check for a file: the xxe module rebuilds the request with the mutator for uploads."""
    request = Request(
        "http://perdu.com/", method="POST", file_params=[["t", (value, b"content", "text/plain")] for value in VALUES]
    )
    request.path_id = 7
    persister = AsyncMock()
    persister.get_path_by_id.return_value = request
    respx.route(host="wapiti3.ovh").mock(return_value=httpx.Response(200, json={"7": {"74": [{
        "date": "2019-08-17T16:52:41+00:00", "url": "https://wapiti3.ovh/x.txt", "ip": "192.168.2.1",
        "size": 999, "payload": "linux2"
    }]}}))
    configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    options = {"timeout": 1, "level": 1, "max_same_name": max_same_name}

    async with AsyncCrawler.with_configuration(configuration) as crawler:
        await ModuleXxe(crawler, persister, options, configuration).finish()

    assert persister.add_payload.call_count == 1
    file_params = persister.add_payload.call_args[1]["request"].file_params
    assert {i for i, (__, value) in enumerate(file_params) if value[0] != VALUES[i]} == {reported}
