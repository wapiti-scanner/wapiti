"""Golden tests: the bytes Wapiti actually puts on the wire, before and after a trip through the session database.

The expected values freeze the current behavior: a change to how requests are serialized or stored must show up
here as an explicit diff.
"""
import re

import httpx
import pytest
import respx

from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.crawler import AsyncCrawler, Response
from wapitiCore.net.sql_persister import SqlPersister

ROOT = "http://perdu.com/"

# (request factory, expected method, expected raw path, expected body)
CASES = {
    "get_query": (
        lambda: Request("http://perdu.com/a?q=a+b&r=a%20b&s=a%2Bb&t=%E9&flag"),
        "GET",
        b"/a?q=a+b&r=a%20b&s=a%2Bb&t=%E9&flag",
        b"",
    ),
    "get_query_broken_on_purpose": (
        # Invalid escape, overlong UTF-8, empty pairs, semicolon, quote: a scanner must be able to send them
        lambda: Request("http://perdu.com/a?x=%ZZ&y=%C0%AE&&z=1;id&w='or'1&v=a b\u00e9"),
        "GET",
        b"/a?x=%ZZ&y=%C0%AE&&z=1;id&w='or'1&v=a%20b%C3%A9",
        b"",
    ),
    "get_list": (
        lambda: Request("http://perdu.com/a", get_params=[["q", "a b"], ["q", "a+b"], ["flag", None], ["e", ""]]),
        "GET",
        b"/a?q=a%20b&q=a%2Bb&flag&e=",
        b"",
    ),
    "post_list": (
        lambda: Request(
            "http://perdu.com/form?x=a b",
            method="POST",
            post_params=[["a", "1"], ["a", "2"], ["flag", None], ["s", "a b'/&="]],
        ),
        "POST",
        b"/form?x=a%20b",
        b"a=1&a=2&flag&s=a+b%27%2F%26%3D",
    ),
    "get_dot_segments": (
        lambda: Request("http://perdu.com/cgi-bin/../.%2e/./etc/passwd;x=1?a=b"),
        "GET",
        b"/cgi-bin/../.%2e/./etc/passwd;x=1?a=b",
        b"",
    ),
    "get_backslashes_double_slashes_and_nul": (
        lambda: Request("http://perdu.com//a\\..\\b//c%00.php?f=..\\..\\win.ini&x=%00&y=%0d%0aX:1"),
        "GET",
        b"//a\\..\\b//c%00.php?f=..\\..\\win.ini&x=%00&y=%0d%0aX:1",
        b"",
    ),
    "get_unsafe_path": (
        lambda: Request("http://perdu.com/caf\u00e9 <b>/${x}"),
        "GET",
        b"/caf%C3%A9%20%3Cb%3E/$%7Bx%7D",
        b"",
    ),
    "post_urlencoded_string": (
        lambda: Request("http://perdu.com/login", method="POST", post_params="e=a%26b&s=a+b"),
        "POST",
        b"/login",
        b"e=a%26b&s=a+b",
    ),
    "post_urlencoded_string_broken_on_purpose": (
        # Same as the query string: what --data or the Nikto database gives must reach the target untouched
        lambda: Request(
            "http://perdu.com/login", method="POST", post_params="x=%ZZ&y=%C0%AE&&z=1;id&w='or'1&v=a b\u00e9"
        ),
        "POST",
        b"/login",
        b"x=%ZZ&y=%C0%AE&&z=1;id&w='or'1&v=a b\xc3\xa9",
    ),
    "post_list_text_plain": (
        # Wapiti sends such a form urlencoded: it must still have parameters to attack once reloaded
        lambda: Request("http://perdu.com/form", method="POST", post_params=[["a", "b c"]], enctype="text/plain"),
        "POST",
        b"/form",
        b"a=b+c",
    ),
    "post_json": (
        lambda: Request(
            "http://perdu.com/api",
            method="POST",
            post_params='{"a": "\\u00e9t\\u00e9", "b": [1, 2]}',
            enctype="application/json",
        ),
        "POST",
        b"/api",
        b'{"a": "\\u00e9t\\u00e9", "b": [1, 2]}',
    ),
    "post_multipart": (
        lambda: Request(
            "http://perdu.com/upload",
            method="POST",
            post_params=[["tag[]", "red"], ["tag[]", "blue"]],
            file_params=[["upload", ("pix.gif", b"GIF89a", "image/gif")]],
        ),
        "POST",
        b"/upload",
        (
            b'--BOUNDARY\r\nContent-Disposition: form-data; name="tag[]"\r\n\r\nred\r\n'
            b'--BOUNDARY\r\nContent-Disposition: form-data; name="tag[]"\r\n\r\nblue\r\n'
            b'--BOUNDARY\r\nContent-Disposition: form-data; name="upload"; filename="pix.gif"\r\n'
            b"Content-Type: image/gif\r\n\r\nGIF89a\r\n--BOUNDARY--\r\n"
        ),
    ),
    "post_multipart_without_file": (
        # The fields keep their order, even those sharing a name
        lambda: Request(
            "http://perdu.com/contact",
            method="POST",
            post_params=[["tag[]", "red &="], ["name", "\u00e9t\u00e9"], ["tag[]", "blue"]],
            enctype="multipart/form-data",
        ),
        "POST",
        b"/contact",
        (
            b'--BOUNDARY\r\nContent-Disposition: form-data; name="tag[]"\r\n\r\nred &=\r\n'
            b'--BOUNDARY\r\nContent-Disposition: form-data; name="name"\r\n\r\n\xc3\xa9t\xc3\xa9\r\n'
            b'--BOUNDARY\r\nContent-Disposition: form-data; name="tag[]"\r\n\r\nblue\r\n--BOUNDARY--\r\n'
        ),
    ),
    "post_multipart_binary_file": (
        # Not valid UTF-8, with a NUL byte: a database stricter than SQLite refuses it in a text column
        lambda: Request(
            "http://perdu.com/upload",
            method="POST",
            file_params=[["upload", ("a.bin", b"\x89PNG\x00\xff\xfe\r\n", "image/png")]],
        ),
        "POST",
        b"/upload",
        (
            b'--BOUNDARY\r\nContent-Disposition: form-data; name="upload"; filename="a.bin"\r\n'
            b"Content-Type: image/png\r\n\r\n\x89PNG\x00\xff\xfe\r\n\r\n--BOUNDARY--\r\n"
        ),
    ),
    "post_urlencoded_bytes_not_utf8": (
        # What a browser sends from a page in ISO-8859-1, or a body broken on purpose
        lambda: Request("http://perdu.com/login", method="POST", post_params=b"name=caf\xe9&x=%ZZ&y=\xc0\xae\x00"),
        "POST",
        b"/login",
        b"name=caf\xe9&x=%ZZ&y=\xc0\xae\x00",
    ),
    "post_binary_body": (
        lambda: Request(
            "http://perdu.com/api",
            method="POST",
            post_params=b"\x89PNG\r\n\x00\xff\xfe",
            enctype="application/octet-stream",
        ),
        "POST",
        b"/api",
        b"\x89PNG\r\n\x00\xff\xfe",
    ),
}


def _normalize_boundary(request: httpx.Request) -> bytes:
    match = re.search(r"boundary=([^\s;]+)", request.headers.get("content-type", ""))
    if not match:
        return request.content
    return request.content.replace(match.group(1).encode(), b"BOUNDARY")


async def _wire(request: Request):
    """Send the request through the crawler and return (method, raw path, body) as received by the server."""
    # Mock at the httpx level: the default mocker rebuilds the request from what reaches httpcore and parses the
    # URL again, which would hide the dot segments we send
    with respx.mock(using="httpx") as router:
        route = router.route().mock(return_value=httpx.Response(200, text="OK"))
        async with AsyncCrawler.with_configuration(CrawlerConfiguration(Request(ROOT), timeout=1)) as crawler:
            await crawler.async_send(request)
        sent = route.calls[0].request
        return sent.method, sent.url.raw_path, _normalize_boundary(sent)


def _response(request: Request) -> Response:
    return Response(httpx.Response(200, text="OK"), request.url)


async def _reload_all(tmp_path, factory):
    """Store the request through every write path and read it back through every read path."""
    persister = SqlPersister(str(tmp_path / "crawl.db"))
    await persister.create()
    await persister.set_root_url(ROOT)

    reloaded = {}

    single = factory()
    await persister.save_request(single, _response(single))
    getter = persister.get_links if single.method == "GET" else persister.get_forms
    reloaded["save_request"] = [request async for request, _ in getter()][0]

    # Bulk insert (more than one request goes through the executemany path)
    await persister.flush_session()
    persister = SqlPersister(str(tmp_path / "crawl2.db"))
    await persister.create()
    await persister.set_root_url(ROOT)
    first, second = factory(), factory()
    await persister.save_requests([(first, _response(first)), (second, _response(second))])
    getter = persister.get_links if first.method == "GET" else persister.get_forms
    bulk = [request async for request, _ in getter()]
    assert len(bulk) == 2
    reloaded["save_requests"] = bulk[0]
    reloaded["get_path_by_id"] = await persister.get_path_by_id(bulk[1].path_id)

    evil = factory()
    await persister.add_payload("vulnerability", "mod_test", "Test", 1, evil, "param", "info", [], _response(evil))
    reloaded["add_payload"] = [payload async for payload in persister.get_payloads()][0].evil_request

    await persister.close()
    return reloaded


@pytest.mark.asyncio
@pytest.mark.parametrize("case", CASES)
async def test_wire_bytes_are_frozen_and_survive_the_session_database(tmp_path, case):
    factory, method, raw_path, body = CASES[case]

    assert await _wire(factory()) == (method, raw_path, body)

    original = factory()
    for read_path, request in (await _reload_all(tmp_path, factory)).items():
        assert await _wire(request) == (method, raw_path, body), read_path
        # The decoded view the attack modules work on is the same too
        assert request == original, read_path
        assert request.post_params == original.post_params, read_path
