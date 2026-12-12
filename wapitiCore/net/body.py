#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2026 Nicolas Surribas
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
"""Reading of HTTP response bodies with a limit on the size kept in memory.

httpx reads a body entirely and decompresses each piece received from the network in one go: a small compressed
response can become gigabytes. The body is read here by small pieces, decompressed by pieces of limited size and
the reading stops as soon as the limit is passed. The body is then truncated, not dropped.
"""
import zlib
from typing import Iterator, List

import httpx
from httpx._decoders import SUPPORTED_DECODERS

try:
    import brotli
except ImportError:  # pragma: no cover
    brotli = None

# Key of httpx.Response.extensions telling that the body was cut at the size limit
TRUNCATED = "wapiti_truncated"
# Size of the pieces of the raw (still compressed) body given to the decoders
READ_SIZE = 4096
# Size of the pieces of decompressed data given by the decoders: what may be held over the limit
PIECE_SIZE = 65536
# Size of the pieces given to a decoder which can't limit its output: 64 bytes of zstd can't make more than 2 MiB
UNBOUNDED_READ_SIZE = 64
DECODING_ERRORS = (zlib.error, httpx.DecodingError) + ((brotli.error,) if brotli else ())
# The output of brotli can be limited since the version 1.2 of the library
BOUNDED_BROTLI = brotli is not None and hasattr(getattr(brotli, "Decompressor", None), "can_accept_more_data")


class ZlibDecoder:
    """gzip and deflate decoder giving its output by pieces of limited size."""

    def __init__(self, wbits: int):
        self._wbits = wbits
        self._decompressor = zlib.decompressobj(wbits)
        self._first_attempt = True

    def _decompress(self, data: bytes) -> bytes:
        was_first_attempt, self._first_attempt = self._first_attempt, False
        try:
            return self._decompressor.decompress(data, PIECE_SIZE)
        except zlib.error:
            if was_first_attempt and self._wbits == zlib.MAX_WBITS:
                # Some servers send a raw deflate stream, without the zlib header
                self._decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                return self._decompressor.decompress(data, PIECE_SIZE)
            raise

    def decode(self, data: bytes) -> Iterator[bytes]:
        while True:
            piece = self._decompress(data)
            # The input which was not used because the piece was full
            data = self._decompressor.unconsumed_tail
            if piece:
                yield piece
            if not data and len(piece) < PIECE_SIZE:
                break

    def flush(self) -> bytes:
        return b""


class BrotliDecoder:
    """Brotli decoder giving its output by pieces of limited size (a piece may be a bit larger)."""

    def __init__(self):
        self._decompressor = brotli.Decompressor()

    def decode(self, data: bytes) -> Iterator[bytes]:
        while True:
            piece = self._decompressor.process(data, output_buffer_limit=PIECE_SIZE)
            # Once the piece is full the decoder only takes an empty input, until it gave all its pending output
            data = b""
            if piece:
                yield piece
            elif self._decompressor.can_accept_more_data():
                break

    def flush(self) -> bytes:
        return b""


class UnboundedDecoder:
    """Decoder of httpx, for encodings whose library can't limit the output (zstd): it is fed by very small pieces."""

    def __init__(self, decoder):
        self._decoder = decoder

    def decode(self, data: bytes) -> Iterator[bytes]:
        for offset in range(0, len(data), UNBOUNDED_READ_SIZE):
            yield self._decoder.decode(data[offset:offset + UNBOUNDED_READ_SIZE])

    def flush(self) -> bytes:
        # This is where httpx complains about an incomplete body
        return self._decoder.flush()


def get_decoders(response: httpx.Response) -> List:
    """Give the decoders to apply, in that order, to the raw body of the response."""
    decoders = []
    for value in response.headers.get_list("content-encoding", split_commas=True):
        encoding = value.strip().lower()
        if encoding == "gzip":
            decoders.append(ZlibDecoder(zlib.MAX_WBITS | 16))
        elif encoding == "deflate":
            decoders.append(ZlibDecoder(zlib.MAX_WBITS))
        elif encoding == "br" and BOUNDED_BROTLI:
            decoders.append(BrotliDecoder())
        elif encoding != "identity" and encoding in SUPPORTED_DECODERS:
            decoders.append(UnboundedDecoder(SUPPORTED_DECODERS[encoding]()))
        # Like httpx, an unknown encoding is ignored

    # Content-Encoding lists the encodings in the order they were applied
    decoders.reverse()
    return decoders


def decode(decoders: List, data: bytes) -> Iterator[bytes]:
    """Pass the data through the decoders, giving the result by pieces as soon as they are decoded."""
    if not decoders:
        yield data
        return

    for piece in decoders[0].decode(data):
        yield from decode(decoders[1:], piece)


def is_truncated(response: httpx.Response) -> bool:
    """Tell if the body of the response was cut at the size limit."""
    return bool(response.extensions.get(TRUNCATED))


async def read_body(response: httpx.Response, max_size: int) -> bool:
    """Read the body of a streamed response and close it, keeping at most max_size bytes once decompressed.

    Without limit (max_size <= 0) httpx reads the whole body. Returns True if the body was truncated."""
    if hasattr(response, "_content"):
        return is_truncated(response)

    if max_size <= 0:
        try:
            await response.aread()
        finally:
            await response.aclose()
        return False

    decoders = get_decoders(response)
    chunks = []
    size = 0

    try:
        async for data in response.aiter_raw(READ_SIZE):
            for piece in decode(decoders, data):
                chunks.append(piece)
                size += len(piece)
                if size > max_size:
                    break

            if size > max_size:
                # The rest of the body is neither read nor decoded
                break
        else:
            for index, decoder in enumerate(decoders):
                chunks.extend(decode(decoders[index + 1:], decoder.flush()))
    except DECODING_ERRORS as exception:
        if isinstance(exception, httpx.DecodingError):
            raise
        raise httpx.DecodingError(str(exception), request=getattr(response, "_request", None)) from exception
    finally:
        await response.aclose()

    content = b"".join(chunks)
    truncated = len(content) > max_size
    # This is what httpx.Response.aread() does with the whole body
    response._content = content[:max_size]  # pylint: disable=protected-access
    if truncated:
        response.extensions[TRUNCATED] = True
    return truncated
