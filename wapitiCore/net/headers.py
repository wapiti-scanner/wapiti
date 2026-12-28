#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2026 Nicolas SURRIBAS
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
"""HTTP headers handled as bytes: httpx only encodes ASCII text."""
from typing import Optional, Tuple, Union

import httpx


def header_bytes(text: str) -> bytes:
    """Bytes of a header given on the command line. httpx only accepts ASCII text, but sends bytes as they are.

    surrogateescape: Python decodes the arguments with it, so bytes which are not UTF-8 are sent as they were typed.
    """
    return text.encode("utf-8", "surrogateescape")


def raw_header(headers: httpx.Headers, name: str) -> Optional[bytes]:
    """Value of a header, not decoded: the text given by httpx depends on the other headers."""
    values = [value for key, value in headers.raw if key.lower() == name.lower().encode()]
    return b", ".join(values) if values else None


def set_raw_header(headers: httpx.Headers, name: str, value: bytes, before: Tuple[bytes, ...] = ()):
    """Set a header to the given bytes, at the same place if it was there, otherwise before the first header whose
    lowercase name is in "before", or at the end.

    The object is modified, not replaced: the request keeps it as the headers which were sent (sent_headers).
    """
    name = name.encode()
    result = []
    found = False
    for key, current in headers.raw:
        if key.lower() != name.lower():
            result.append((key, current))
        elif not found:
            result.append((name, value))
            found = True

    if not found:
        position = next((i for i, (key, _) in enumerate(result) if key.lower() in before), len(result))
        result.insert(position, (name, value))

    # httpx remembers the encoding it detected: forget it, the value may need another one
    headers.encoding = None
    for key in list(headers):
        del headers[key]
    headers.update(result)
    headers.encoding = None


def merge_headers(headers: httpx.Headers, *updates: Union[httpx.Headers, dict]) -> httpx.Headers:
    """Return a copy of the headers where those of the updates replace the ones of the same name.

    Headers.update does the same but decodes the replaced values, which fails when their encodings differ.
    """
    result = headers.raw
    for update in updates:
        new_headers = httpx.Headers(update).raw
        names = {name.lower() for name, _ in new_headers}
        result = [(name, value) for name, value in result if name.lower() not in names] + new_headers
    return httpx.Headers(result)
