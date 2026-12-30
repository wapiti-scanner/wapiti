"""--skip: the parameters given by the user are sent, but never attacked."""
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from wapitiCore.attack.attack import Mutator, XXEUploadMutator
from wapitiCore.attack.mod_upload import ModuleUpload, UploadMutator
from wapitiCore.attack.mod_xxe import ModuleXxe
from wapitiCore.model import str_to_payloadinfo
from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.crawler import AsyncCrawler

NAME = "a[b c]é"
ENCODED_NAME = "a%5Bb%20c%5D%C3%A9"
FILE = ("a.txt", b"content", "text/plain")


@pytest.mark.parametrize(
    "skip, attacked",
    [(NAME, {"other"}), (ENCODED_NAME, {"other"}), ("a", {ENCODED_NAME, "other"}), ("other", {ENCODED_NAME})]
)
@pytest.mark.parametrize("situation", ["get_params", "post_params", "file_params"])
def test_mutator(situation, skip, attacked):
    value = FILE if situation == "file_params" else "x"
    method = "GET" if situation == "get_params" else "POST"
    request = Request("http://perdu.com/", method=method, **{situation: [[NAME, value], ["other", value]]})

    mutated = list(Mutator(skip={skip}).mutate(request, str_to_payloadinfo(["INJECTED"])))
    assert {parameter.name for __, parameter, __ in mutated} == attacked
    # The skipped parameter is still sent
    assert all(len(getattr(evil_request, situation)) == 2 for evil_request, __, __ in mutated)


@pytest.mark.parametrize("skip", [NAME, ENCODED_NAME])
def test_upload_mutators_and_json(skip):
    request = Request("http://perdu.com/", method="POST", file_params=[[NAME, FILE], ["other", FILE]])
    payloads = str_to_payloadinfo(["INJECTED"])
    assert {parameter.name for __, parameter, __ in UploadMutator(skip={skip}).mutate(request)} == {"other"}
    assert {parameter.name for __, parameter, __ in XXEUploadMutator(skip={skip}).mutate(request, payloads)} == {"other"}

    request = Request(
        "http://perdu.com/", method="POST", enctype="application/json", post_params='{"a[b c]é": "1", "other": "2"}'
    )
    assert {parameter.name for __, parameter, __ in Mutator(skip={skip}).mutate(request, payloads)} == {"other"}


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("module_class", [ModuleUpload, ModuleXxe])
async def test_modules_sending_files(module_class):
    route = respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))
    request = Request("http://perdu.com/", method="POST", file_params=[["kept", ("kept.txt", b"x", "text/plain")],
                                                                       ["other", ("other.txt", b"x", "text/plain")]])
    configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    options = {"timeout": 1, "level": 1, "skipped_parameters": {"kept"}}
    async with AsyncCrawler.with_configuration(configuration) as crawler:
        module = module_class(crawler, AsyncMock(), options, configuration)
        module.do_post = True
        await module.attack(request)

    # The xxe module also sends requests without any file
    bodies = [call.request.content for call in route.calls if b"filename=" in call.request.content]
    assert bodies
    assert all(b'filename="kept.txt"' in body for body in bodies)
    assert any(b'filename="other.txt"' not in body for body in bodies)


def test_user_names_are_not_modified():
    """The set is shared by all the modules: the names a mutator always skips must not be added to it."""
    skip = {"foo"}
    request = Request("http://perdu.com/?foo=1&JSESSIONID=2&bar=3")
    mutated = Mutator(skip=skip).mutate(request, str_to_payloadinfo(["INJECTED"]))
    assert [parameter.name for __, parameter, __ in mutated] == ["bar"]
    assert skip == {"foo"}
