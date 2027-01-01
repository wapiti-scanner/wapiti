"""The request line and the body Wapiti writes on a real socket: respx stops before the HTTP library serializes
the request."""
import asyncio
import re
import socket
import ssl
import struct
from pathlib import Path

import pytest

from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential
from wapitiCore.net.crawler import AsyncCrawler


SSL_DIRECTORY = Path(__file__).parent.parent / "data" / "ssl"


class RecordingServer:
    """Minimal HTTP server recording the request lines and the bodies it receives. /redirect answers with a
    redirection.

    It also acts as a tunneling proxy: after a CONNECT it plays the part of the HTTPS server itself.
    """

    def __init__(self):
        self.request_lines = []
        self.bodies = []
        self.content_types = []
        self.heads = []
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

        self.heads.append(head)
        length = re.search(rb"\r\ncontent-length: *(\d+)", head, re.IGNORECASE)
        self.bodies.append(await reader.readexactly(int(length.group(1))) if length else b"")
        content_type = re.search(rb"\r\ncontent-type: *([^\r]*)", head, re.IGNORECASE)
        self.content_types.append(content_type.group(1) if content_type else None)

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


class Socks5Relay:
    """Minimal SOCKS5 proxy (no authentication, CONNECT only) relaying bytes to the requested destination."""

    def __init__(self):
        self.destinations = []
        self.port = 0
        self._server = None

    @staticmethod
    async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        _version, methods_count = await reader.readexactly(2)
        await reader.readexactly(methods_count)
        writer.write(b"\x05\x00")  # no authentication
        _version, _command, _reserved, address_type = await reader.readexactly(4)
        if address_type == 1:
            host = socket.inet_ntoa(await reader.readexactly(4))
        else:
            host = (await reader.readexactly((await reader.readexactly(1))[0])).decode()
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        self.destinations.append((host, port))

        remote_reader, remote_writer = await asyncio.open_connection(host, port)
        writer.write(b"\x05\x00\x00\x01" + bytes(6))  # success
        await writer.drain()
        await asyncio.gather(self._pipe(reader, remote_writer), self._pipe(remote_reader, writer))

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
            # A query string given as such is sent as is, broken encoding included
            await crawler.async_send(Request(f"{root}/c?x=a+b&y=%ZZ&&z=%C0%AE;id&w='"))
            await crawler.async_send(Request(f"{root}/d", get_params=[["x", "a+b"], ["flag", None]]))
            # Backslashes, double slashes, encoded NUL byte and line break
            await crawler.async_send(Request(f"{root}/e\\..\\..\\win.ini?f=..\\..\\win.ini"))
            await crawler.async_send(Request(f"{root}//evil.com/%2f..//f"))
            await crawler.async_send(Request(f"{root}/g%00.php?x=%00&y=%0d%0aX:1"))

        assert server.request_lines == [
            b"GET /cgi-bin/../.%2e/./etc/passwd?q=a%20b&r=a%2Bb HTTP/1.1",
            b"POST /a/./b?x=a%20b HTTP/1.1",
            b"GET /c?x=a+b&y=%ZZ&&z=%C0%AE;id&w=' HTTP/1.1",
            b"GET /d?x=a%2Bb&flag HTTP/1.1",
            b"GET /e\\..\\..\\win.ini?f=..\\..\\win.ini HTTP/1.1",
            b"GET //evil.com/%2f..//f HTTP/1.1",
            b"GET /g%00.php?x=%00&y=%0d%0aX:1 HTTP/1.1",
        ]


@pytest.mark.asyncio
async def test_body_is_sent_byte_for_byte():
    async with RecordingServer() as server:
        root = f"http://127.0.0.1:{server.port}"
        async with _crawler(root) as crawler:
            # A body given as such is sent as is, broken encoding included
            await crawler.async_send(Request(f"{root}/a", method="POST", post_params="x=a+b&y=%ZZ&&z=%C0%AE;id&w='"))
            await crawler.async_send(Request(f"{root}/b", post_params=[["x", "a b"], ["x", "a+b"], ["flag", None]]))
            await crawler.async_send(
                Request(f"{root}/c", method="POST", post_params='{"a": "\u00e9"}', enctype="application/json")
            )
            await crawler.async_send(Request(f"{root}/d", method="POST"))

        assert server.bodies == [
            b"x=a+b&y=%ZZ&&z=%C0%AE;id&w='",
            b"x=a+b&x=a%2Bb&flag",
            b'{"a": "\xc3\xa9"}',
            b"",
        ]
        assert server.content_types == [
            b"application/x-www-form-urlencoded",
            b"application/x-www-form-urlencoded",
            b"application/json",
            b"application/x-www-form-urlencoded",
        ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "headers",
    [
        {},
        # Stored in the session: the request of a browser, or the one sent by an older version of Wapiti
        {"Content-Type": "multipart/form-data; boundary=----WebKitFormBoundary", "Content-Length": "300"},
        {"Content-Type": "application/x-www-form-urlencoded", "Content-Length": "8"},
    ],
)
async def test_multipart_body_without_file_matches_its_content_type(headers):
    async with RecordingServer() as server:
        root = f"http://127.0.0.1:{server.port}/"
        request = Request(
            root, method="POST", enctype="multipart/form-data", post_params=[["a", "x y"], ["b", None]], headers=headers
        )
        async with _crawler(root) as crawler:
            await crawler.async_send(request)

    match = re.fullmatch(rb"multipart/form-data; boundary=(.+)", server.content_types[0])
    assert match
    assert server.bodies[0].replace(match.group(1), b"BOUNDARY") == (
        b'--BOUNDARY\r\nContent-Disposition: form-data; name="a"\r\n\r\nx y\r\n'
        b'--BOUNDARY\r\nContent-Disposition: form-data; name="b"\r\n\r\n\r\n--BOUNDARY--\r\n'
    )


@pytest.mark.asyncio
async def test_non_ascii_header_is_sent_byte_for_byte():
    """Request headers given as bytes, as the Swagger import does, must not be decoded or dropped on the way"""
    headers = {b"X-City": "Orl\u00e9ans".encode("utf-8")}
    async with RecordingServer() as server:
        root = f"http://127.0.0.1:{server.port}"
        async with _crawler(root, headers={"X-Operator": "1"}) as crawler:
            await crawler.async_send(Request(f"{root}/a", headers=headers))
            await crawler.async_send(Request(f"{root}/b", post_params=[["x", "y"]], headers=headers))

        assert len(server.heads) == 2
        for head in server.heads:
            assert b"\r\nX-City: Orl\xc3\xa9ans\r\n" in head
            assert b"\r\nX-Operator: 1\r\n" in head


@pytest.mark.asyncio
async def test_non_ascii_operator_headers_are_sent_byte_for_byte():
    """The values of -H, -A and -C: Python decodes the bytes which are not UTF-8 with surrogateescape"""
    headers = {
        "X-City": "Orl\u00e9ans",
        "X-Latin": b"Orl\xe9ans".decode("utf-8", "surrogateescape"),
        "User-Agent": "\u65e5\u672c",
        "Cookie": "a=\u00e9",
    }
    expected = [
        b"X-City: Orl\xc3\xa9ans",
        b"X-Latin: Orl\xe9ans",
        b"User-Agent: \xe6\x97\xa5\xe6\x9c\xac",
        b"Cookie: a=\xc3\xa9",
    ]
    async with RecordingServer() as server:
        root = f"http://127.0.0.1:{server.port}"
        async with _crawler(root, headers=headers) as crawler:
            await crawler.async_send(Request(f"{root}/a"))
            await crawler.async_send(Request(f"{root}/b", post_params=[["x", "y"]]))
            await crawler.async_send(Request(f"{root}/redirect"), follow_redirects=True)
            # Attack modules replace some headers
            await crawler.async_send(Request(f"{root}/c"), headers={"User-Agent": "payload"})

        assert len(server.heads) == 5
        for head in server.heads[:4]:
            lines = head.split(b"\r\n")
            assert [line for line in expected if lines.count(line) != 1] == []
            assert head.lower().count(b"\r\nuser-agent:") == 1
        assert b"\r\nUser-Agent: payload\r\n" in server.heads[4]
        assert expected[1] in server.heads[4]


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


@pytest.mark.asyncio
async def test_request_line_is_kept_through_a_socks_proxy():
    async with RecordingServer() as server, Socks5Relay() as socks:
        root = f"http://127.0.0.1:{server.port}"
        async with _crawler(root, proxy=f"socks5://127.0.0.1:{socks.port}/") as crawler:
            await crawler.async_send(Request(f"{root}/a/../b?q=a b"))
            response = await crawler.async_send(Request(f"{root}/redirect?a=b"), follow_redirects=True)

        assert response.status == 200
        assert set(socks.destinations) == {("127.0.0.1", server.port)}
        # A SOCKS proxy relays bytes: the request line is the one sent without a proxy
        assert server.request_lines == [
            b"GET /a/../b?q=a%20b HTTP/1.1",
            b"GET /redirect?a=b HTTP/1.1",
            b"GET /page?x=a+b HTTP/1.1",
        ]
