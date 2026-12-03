"""The request line Wapiti writes on a real socket: respx stops before the HTTP library serializes the request."""
import asyncio
import re
import ssl
from pathlib import Path

import pytest

from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential
from wapitiCore.net.crawler import AsyncCrawler


SSL_DIRECTORY = Path(__file__).parent.parent / "data" / "ssl"


class RecordingServer:
    """Minimal HTTP server recording the request lines it receives. /redirect answers with a redirection.

    It also acts as a tunneling proxy: after a CONNECT it plays the part of the HTTPS server itself.
    """

    def __init__(self):
        self.request_lines = []
        self.digest_uris = []
        self.port = 0
        self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        head = await reader.readuntil(b"\r\n\r\n")
        request_line = head.split(b"\r\n", 1)[0]
        self.request_lines.append(request_line)
        if request_line.startswith(b"CONNECT "):
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_context.load_cert_chain(SSL_DIRECTORY / "cert.pem", SSL_DIRECTORY / "key.pem")
            await writer.start_tls(ssl_context)
            # What follows is the request the client sends to the HTTPS server through the tunnel
            head = await reader.readuntil(b"\r\n\r\n")
            request_line = head.split(b"\r\n", 1)[0]
            self.request_lines.append(request_line)

        if b"/digest" in request_line and b"authorization: digest" not in head.lower():
            writer.write(
                b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm="r", nonce="abc", qop="auth"\r\n'
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        elif b"/digest" in request_line:
            self.digest_uris.append(re.search(rb'uri="([^"]*)"', head).group(1))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        elif b"/redirect" in request_line:
            writer.write(
                b"HTTP/1.1 302 Found\r\nLocation: /landing/../page?x=a+b\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
        else:
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
        await writer.drain()
        writer.close()

    async def __aenter__(self):
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_):
        self._server.close()
        await self._server.wait_closed()


def _crawler(root: str, **kwargs) -> AsyncCrawler:
    return AsyncCrawler.with_configuration(CrawlerConfiguration(Request(root), timeout=2, **kwargs))


@pytest.mark.asyncio
async def test_request_line_is_sent_byte_for_byte():
    async with RecordingServer() as server:
        root = f"http://127.0.0.1:{server.port}"
        async with _crawler(root) as crawler:
            await crawler.async_send(Request(f"{root}/cgi-bin/../.%2e/./etc/passwd?q=a b&r=a%2Bb"))
            await crawler.async_send(Request(f"{root}/a/./b?x=a b", method="POST", post_params=[["n", "v"]]))

        assert server.request_lines == [
            b"GET /cgi-bin/../.%2e/./etc/passwd?q=a%20b&r=a%2Bb HTTP/1.1",
            b"POST /a/./b?x=a%20b HTTP/1.1",
        ]


@pytest.mark.asyncio
async def test_followed_redirect_is_sent_to_its_own_target():
    async with RecordingServer() as server:
        root = f"http://127.0.0.1:{server.port}"
        async with _crawler(root) as crawler:
            response = await crawler.async_send(Request(f"{root}/redirect?a=b"), follow_redirects=True)

        assert response.status == 200
        # The redirect location is resolved by httpx, like before: only our own requests are sent verbatim
        assert server.request_lines == [
            b"GET /redirect?a=b HTTP/1.1",
            b"GET /page?x=a+b HTTP/1.1",
        ]


@pytest.mark.asyncio
async def test_request_line_is_kept_through_an_http_proxy():
    async with RecordingServer() as proxy:
        async with _crawler("http://perdu.com/", proxy=f"http://127.0.0.1:{proxy.port}/") as crawler:
            await crawler.async_send(Request("http://perdu.com/a/../b?q=a b"))

        assert proxy.request_lines == [b"GET http://perdu.com/a/../b?q=a%20b HTTP/1.1"]


@pytest.mark.asyncio
async def test_request_line_keeps_the_origin_form_inside_a_proxy_tunnel():
    async with RecordingServer() as proxy:
        async with _crawler("https://perdu.com/", proxy=f"http://127.0.0.1:{proxy.port}/") as crawler:
            response = await crawler.async_send(Request("https://perdu.com/a/../b?q=a b"))

        assert response.status == 200
        assert proxy.request_lines == [
            b"CONNECT perdu.com:443 HTTP/1.1",
            b"GET /a/../b?q=a%20b HTTP/1.1",
        ]


@pytest.mark.asyncio
async def test_digest_authentication_signs_the_target_that_is_sent():
    async with RecordingServer() as server:
        root = f"http://127.0.0.1:{server.port}"
        credential = HttpCredential("user", "password", "digest")
        async with _crawler(root, http_credential=credential) as crawler:
            response = await crawler.async_send(Request(f"{root}/digest/../x?q=a b"))

        assert response.status == 200
        assert server.request_lines == [b"GET /digest/../x?q=a%20b HTTP/1.1"] * 2
        # A server checks the uri of the digest against the request line
        assert server.digest_uris == [b"/digest/../x?q=a%20b"]
