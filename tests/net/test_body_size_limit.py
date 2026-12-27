import asyncio
import gzip
import tracemalloc
import zlib
from collections import deque
from typing import Iterator

import brotli
import httpx2
import pytest
import respx2

from wapitiCore.net import Request, body as body_module
from wapitiCore.net.body import READ_SIZE
from wapitiCore.net.classes import CrawlerConfiguration, MAX_PAGE_SIZE
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.explorer import Explorer
from wapitiCore.net.scope import Scope

try:
    # Same library as httpx2: part of Python since the version 3.14
    from compression import zstd
except ImportError:
    zstd = None

needs_zstd = pytest.mark.skipif(zstd is None, reason="needs Python 3.14")

BASE = "http://example.test"
LIMIT = 100_000
PAGE = b"<html><body><a href='/next'>next</a>" + b"A" * 5000 + b"</body></html>"


def raw_deflate(data: bytes) -> bytes:
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return compressor.compress(data) + compressor.flush()


ENCODERS = {
    "identity": lambda data: data,
    "gzip": gzip.compress,
    "deflate": zlib.compress,
    "raw deflate": raw_deflate,
    "br": brotli.compress,
    "gzip, br": lambda data: brotli.compress(gzip.compress(data)),
}


class Stream(httpx2.AsyncByteStream):
    """Body given piece by piece like a real connection does (a body given as bytes is decoded by httpx2 at once)."""

    def __init__(self, body: bytes, size: int = 65536):
        self._body = body
        self._size = size
        self.sent = 0

    async def __aiter__(self):
        for offset in range(0, len(self._body), self._size):
            chunk = self._body[offset:offset + self._size]
            self.sent += len(chunk)
            yield chunk


def streamed(body: bytes, encoding: str = "identity", status: int = 200, **headers) -> httpx2.Response:
    headers.setdefault("Content-Type", "text/html")
    if encoding != "identity":
        headers["Content-Encoding"] = "deflate" if encoding == "raw deflate" else encoding
    return httpx2.Response(status, headers=headers, stream=Stream(body))


def crawler(max_page_size: int = LIMIT) -> AsyncCrawler:
    return AsyncCrawler.with_configuration(CrawlerConfiguration(Request(BASE + "/"), max_page_size=max_page_size))


def test_default_limit():
    assert CrawlerConfiguration(Request(BASE + "/")).max_page_size == MAX_PAGE_SIZE == 2097152


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ENCODERS)
@respx2.mock
async def test_small_body_is_complete(encoding):
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(ENCODERS[encoding](PAGE), encoding))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == PAGE
    assert response.content == PAGE.decode()
    assert not response.is_truncated


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ENCODERS)
@respx2.mock
async def test_large_body_is_truncated_at_the_limit(encoding):
    body = b"<html>" + b"A" * (50 * 1024 * 1024)
    compressed = ENCODERS[encoding](body)
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(compressed, encoding))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == body[:LIMIT]
    assert response.is_truncated
    assert response.status == 200


@pytest.mark.asyncio
@respx2.mock
async def test_compressed_bomb_is_not_expanded_in_memory():
    bomb = gzip.compress(b"\0" * (300 * 1024 * 1024))
    assert len(bomb) < MAX_PAGE_SIZE
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(bomb, "gzip"))

    async with crawler(MAX_PAGE_SIZE) as client:
        tracemalloc.start()
        try:
            response = await client.async_send(Request(BASE + "/"))
            __, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    assert len(response.bytes) == MAX_PAGE_SIZE
    assert response.is_truncated
    # The body kept, its pieces before they are joined and some room: far from the 300 MB of the bomb
    assert peak < 4 * MAX_PAGE_SIZE


@pytest.mark.asyncio
@respx2.mock
async def test_reading_stops_at_the_limit():
    stream = Stream(b"A" * (10 * 1024 * 1024), size=READ_SIZE)
    respx2.get(BASE + "/").mock(return_value=httpx2.Response(200, stream=stream))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert len(response.bytes) == LIMIT
    # An endless body would be left the same way: what follows the limit is not asked to the server
    assert stream.sent <= LIMIT + 2 * READ_SIZE


@pytest.mark.asyncio
@respx2.mock
async def test_body_of_exactly_the_limit_is_not_truncated():
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(gzip.compress(b"A" * LIMIT), "gzip"))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == b"A" * LIMIT
    assert not response.is_truncated


@pytest.mark.asyncio
@pytest.mark.parametrize("max_size", [0, 3 * LIMIT])
@respx2.mock
async def test_limit_given_for_a_request(max_size):
    body = b"A" * (2 * LIMIT)
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(gzip.compress(body), "gzip"))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"), max_size=max_size)

    assert response.bytes == body
    assert not response.is_truncated


@pytest.mark.asyncio
@respx2.mock
async def test_post_response_is_truncated_too():
    respx2.post(BASE + "/form").mock(side_effect=lambda request: streamed(gzip.compress(b"A" * (2 * LIMIT)), "gzip"))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/form", method="POST", post_params=[["a", "b"]]))

    assert len(response.bytes) == LIMIT
    assert response.is_truncated


@pytest.mark.asyncio
@respx2.mock
async def test_body_of_a_followed_redirect_is_truncated_too():
    respx2.get(BASE + "/").mock(
        side_effect=lambda request: streamed(gzip.compress(b"A" * (2 * LIMIT)), "gzip", 302, Location="/end")
    )
    respx2.get(BASE + "/end").mock(side_effect=lambda request: streamed(PAGE))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"), follow_redirects=True)

    assert response.bytes == PAGE
    assert len(response.history) == 1
    assert len(response.history[0].bytes) == LIMIT


@pytest.mark.asyncio
@respx2.mock
async def test_streamed_response_is_read_up_to_the_limit():
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(gzip.compress(b"A" * (2 * LIMIT)), "gzip"))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"), stream=True)
        await response.read()

    assert len(response.bytes) == LIMIT
    assert response.is_truncated


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["gzip", "deflate", "br"])
@respx2.mock
async def test_invalid_compressed_body_is_a_request_error(encoding):
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(b"\x01\x02 not compressed " * 50, encoding))

    async with crawler() as client:
        with pytest.raises(httpx2.RequestError):
            await client.async_send(Request(BASE + "/"))


@pytest.mark.asyncio
async def test_explorer_keeps_the_links_of_a_truncated_page():
    index = b"<html><body><a href='/next'>next</a>" + b"A" * (2 * LIMIT) + b"<a href='/late'>late</a></body></html>"

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/":
            return streamed(gzip.compress(index), "gzip")
        if request.url.path in ("/next", "/late"):
            return streamed(b"page " + request.url.path.encode())
        return streamed(b"not found", status=404)

    with respx2.mock(assert_all_mocked=True, assert_all_called=False) as router:
        router.route(url__startswith=BASE + "/").mock(side_effect=handler)
        explorer = Explorer(
            CrawlerConfiguration(Request(BASE + "/"), max_page_size=LIMIT),
            Scope(Request(BASE + "/"), "folder"),
            asyncio.Event(),
        )
        assert explorer.max_page_size == LIMIT
        try:
            found = {
                request.url: response async for request, response in explorer.async_explore(
                    deque([Request(BASE + "/")]), []
                )
            }
        finally:
            await explorer.clean()

    # The page is kept with the beginning of its body: the link after the limit was not read
    assert set(found) == {BASE + "/", BASE + "/next"}
    assert found[BASE + "/"].is_truncated
    assert len(found[BASE + "/"].bytes) == LIMIT


class BufferingDecoder:
    """Stands for a decoder of httpx2 (zstd): it keeps its first input before giving anything."""

    def __init__(self):
        self._kept = None

    def decode(self, data: bytes) -> Iterator[bytes]:
        if self._kept is None:
            self._kept = data
            return
        data, self._kept = self._kept + data, b""
        yield data

    def flush(self) -> Iterator[bytes]:
        data, self._kept = self._kept or b"", b""
        yield data


class FailingDecoder:
    def decode(self, data: bytes) -> Iterator[bytes]:
        yield b""
        raise httpx2.DecodingError("broken stream")

    def flush(self) -> Iterator[bytes]:
        yield b""


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["x-test", "gzip, x-test"])
@respx2.mock
async def test_encoding_decoded_by_httpx_is_truncated_too(monkeypatch, encoding):
    monkeypatch.setitem(body_module.SUPPORTED_DECODERS, "x-test", BufferingDecoder)
    body = b"A" * (3 * LIMIT)
    # x-test is the last encoding applied, so the first one removed: this decoder gives nothing for its first input
    raw = body + b"B" * READ_SIZE if encoding == "x-test" else gzip.compress(body) + b"B" * READ_SIZE
    respx2.get(BASE + "/").mock(
        side_effect=lambda request: httpx2.Response(200, headers={"Content-Encoding": encoding}, stream=Stream(raw))
    )

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == body[:LIMIT]
    assert response.is_truncated


@pytest.mark.asyncio
@respx2.mock
async def test_decoding_error_of_httpx_is_kept(monkeypatch):
    monkeypatch.setitem(body_module.SUPPORTED_DECODERS, "x-test", FailingDecoder)
    respx2.get(BASE + "/").mock(
        side_effect=lambda request: httpx2.Response(200, headers={"Content-Encoding": "x-test"}, stream=Stream(PAGE))
    )

    async with crawler() as client:
        with pytest.raises(httpx2.DecodingError, match="broken stream"):
            await client.async_send(Request(BASE + "/"))


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["identity", "x-unknown", "x-unknown, gzip"])
@respx2.mock
async def test_identity_and_unknown_encodings_are_ignored(encoding):
    raw = gzip.compress(PAGE) if "gzip" in encoding else PAGE
    respx2.get(BASE + "/").mock(
        side_effect=lambda request: httpx2.Response(200, headers={"Content-Encoding": encoding}, stream=Stream(raw))
    )

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == PAGE
    assert not response.is_truncated


@pytest.mark.asyncio
@respx2.mock
async def test_empty_body():
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(b"", "gzip", 204))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == b""
    assert not response.is_truncated


@pytest.mark.asyncio
@respx2.mock
async def test_explorer_limit_can_be_changed():
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(b"A" * (2 * LIMIT)))
    explorer = Explorer(
        CrawlerConfiguration(Request(BASE + "/")), Scope(Request(BASE + "/"), "folder"), asyncio.Event()
    )
    assert explorer.max_page_size == MAX_PAGE_SIZE
    explorer.max_page_size = LIMIT
    assert explorer.max_page_size == LIMIT

    try:
        pages = [response async for __, response in explorer.async_explore(deque([Request(BASE + "/")]), [])]
    finally:
        await explorer.clean()

    assert len(pages) == 1
    assert len(pages[0].bytes) == LIMIT
    assert pages[0].is_truncated


class ClosingStream(Stream):
    closed = False

    async def aclose(self):
        self.closed = True


@pytest.mark.asyncio
@respx2.mock
async def test_redirect_loop_does_not_keep_a_response_open():
    streams = []

    def redirect(request):
        streams.append(ClosingStream(b"moved"))
        return httpx2.Response(302, headers={"Location": "/loop"}, stream=streams[-1])

    respx2.get(BASE + "/loop").mock(side_effect=redirect)

    async with crawler() as client:
        with pytest.raises(httpx2.TooManyRedirects):
            await client.async_send(Request(BASE + "/loop"), follow_redirects=True)

    assert len(streams) > 1
    # A response left open holds its connection: the pool would end up empty
    assert all(stream.closed for stream in streams)


CHAINS = {
    "gzip, br": lambda data: brotli.compress(gzip.compress(data)),
    "br, gzip": lambda data: gzip.compress(brotli.compress(data)),
    "gzip, gzip": lambda data: gzip.compress(gzip.compress(data)),
    "deflate, gzip": lambda data: gzip.compress(zlib.compress(data)),
    "gzip, deflate": lambda data: raw_deflate(gzip.compress(data)),
}


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["identity", "gzip", "br", *CHAINS])
@pytest.mark.parametrize("size", [LIMIT - 1, LIMIT, LIMIT + 1])
@respx2.mock
async def test_body_around_the_limit(encoding, size):
    # Data which compresses badly: the intermediate (still compressed) data is then nearly as large as the body
    body = bytes((index * 7919 + index // 251) % 256 for index in range(size))
    raw = {**ENCODERS, **CHAINS}[encoding](body)
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(raw, encoding))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == body[:LIMIT]
    assert response.is_truncated == (size > LIMIT)


@pytest.mark.asyncio
@respx2.mock
async def test_nested_bomb_is_not_expanded():
    # 200 MB of zeros compressed twice: the intermediate data must not be fully decoded either
    raw = gzip.compress(gzip.compress(b"\0" * 200_000_000))
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(raw, "gzip, gzip"))

    async with crawler() as client:
        tracemalloc.start()
        try:
            response = await client.async_send(Request(BASE + "/"))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    assert len(response.bytes) == LIMIT
    assert response.is_truncated
    assert peak < 10_000_000


@pytest.mark.asyncio
@respx2.mock
async def test_old_brotli_library_is_left_to_httpx(monkeypatch):
    monkeypatch.setattr(body_module, "BOUNDED_BROTLI", False)
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(brotli.compress(PAGE), "br"))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == PAGE


@needs_zstd
@pytest.mark.asyncio
@respx2.mock
async def test_zstd_page_is_decoded():
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(zstd.compress(PAGE), "zstd"))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"))

    assert response.bytes == PAGE
    assert not response.is_truncated


@needs_zstd
@pytest.mark.asyncio
@respx2.mock
async def test_zstd_bomb_is_truncated():
    raw = zstd.compress(b"\0" * 300_000_000)
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(raw, "zstd"))

    async with crawler() as client:
        tracemalloc.start()
        try:
            response = await client.async_send(Request(BASE + "/"))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    assert len(response.bytes) == LIMIT
    assert response.is_truncated
    assert peak < 10_000_000


@needs_zstd
@pytest.mark.asyncio
@respx2.mock
async def test_incomplete_zstd_body_is_an_error():
    raw = zstd.compress(PAGE)[:-10]
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(raw, "zstd"))

    async with crawler() as client:
        with pytest.raises(httpx2.DecodingError):
            await client.async_send(Request(BASE + "/"))


@pytest.mark.asyncio
@respx2.mock
async def test_truncated_body_is_not_read_twice():
    respx2.get(BASE + "/").mock(side_effect=lambda request: streamed(b"A" * (2 * LIMIT)))

    async with crawler() as client:
        response = await client.async_send(Request(BASE + "/"), stream=True)
        await response.read()
        await response.read()

    assert len(response.bytes) == LIMIT
    assert response.is_truncated
