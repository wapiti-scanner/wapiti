import asyncio
import re
from collections import deque

import httpx2
import pytest
import respx2

from wapitiCore.controller.wapiti import Wapiti
from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.explorer import Explorer
from wapitiCore.net.scope import Scope, literal_translate

BASE = "http://example.test"
INDEX = (
    "<html><body>"
    "<a href='/logout*'>Logout</a>"
    "<a href='/logout_everywhere'>Logout everywhere</a>"
    "<a href='/profile'>Profile</a>"
    "</body></html>"
)


async def _crawl(excluded_urls):
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/":
            return httpx2.Response(200, text=INDEX, headers={"Content-Type": "text/html"})
        if request.url.path in ("/logout*", "/logout_everywhere", "/profile"):
            return httpx2.Response(200, text=f"page {request.url.path}", headers={"Content-Type": "text/html"})
        # Anything else, including the soft 404 probes of the explorer
        return httpx2.Response(404, text="not found", headers={"Content-Type": "text/html"})

    with respx2.mock(assert_all_mocked=True, assert_all_called=False) as router:
        router.route(url__startswith=BASE + "/").mock(side_effect=handler)
        explorer = Explorer(
            CrawlerConfiguration(Request(BASE + "/")),
            Scope(Request(BASE + "/"), "folder"),
            asyncio.Event(),
        )
        try:
            return {
                request.url async for request, _response in explorer.async_explore(
                    deque([Request(BASE + "/")]), excluded_urls
                )
            }
        finally:
            await explorer.clean()


@pytest.mark.asyncio
async def test_wildcard_exclusion_skips_every_matching_url():
    urls = await _crawl([BASE + "/logout*"])
    assert urls == {BASE + "/", BASE + "/profile"}


@pytest.mark.asyncio
async def test_literal_exclusion_only_skips_the_exact_url():
    urls = await _crawl([literal_translate(BASE + "/logout*")])
    assert urls == {BASE + "/", BASE + "/logout_everywhere", BASE + "/profile"}


def test_add_excluded_url_keeps_wildcards_unless_literal(tmp_path):
    wapiti = Wapiti(Request(BASE + "/"), session_dir=str(tmp_path))
    wapiti.add_excluded_url(BASE + "/admin/*")
    wapiti.add_excluded_url(BASE + "/logout*", literal=True)

    pattern, literal = wapiti.excluded_urls
    assert pattern == BASE + "/admin/*"
    assert isinstance(literal, re.Pattern)
    assert literal.match(BASE + "/logout*")
    assert not literal.match(BASE + "/logout_everywhere")
