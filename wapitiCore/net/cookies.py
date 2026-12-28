#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2023 Nicolas SURRIBAS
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
import re
from typing import List, Dict, Optional
from http.cookiejar import CookieJar, Cookie, DefaultCookiePolicy
from urllib.request import Request as UrllibRequest

import httpx

from wapitiCore.net.headers import header_bytes, raw_header, set_raw_header
from wapitiCore.net.jsoncookie import cookie_domain


class SetCookieHeaders:
    """What CookieJar.extract_cookies expects from a response: the headers setting cookies."""

    def __init__(self, response: httpx.Response):
        self._headers = [(name.lower(), self._decode(value)) for name, value in response.headers.raw]

    @staticmethod
    def _decode(value: bytes) -> str:
        # surrogateescape: bytes which are not UTF-8 are kept, they are sent back as they were received
        cookie, separator, attributes = value.decode("utf-8", "surrogateescape").partition(";")
        # CookieJar can't read such bytes in the Path attribute and would ignore all the cookies of the response
        attributes = re.sub("[\udc80-\udcff]", lambda match: f"%{ord(match.group()) - 0xdc00:02X}", attributes)
        return cookie + separator + attributes

    def info(self) -> "SetCookieHeaders":
        return self

    def get_all(self, name: str, default: List[str]) -> List[str]:
        return [value for key, value in self._headers if key == name.lower().encode()] or default


class SessionCookies:
    """Cookies of the crawler, received and sent back as bytes.

    httpx only writes ASCII text in the Cookie header: once a site had set a cookie holding any other character,
    every request having to send it failed. These methods are used as hooks instead, for each request and each
    response, redirects included, and httpx is given a jar that stays empty (unused_jar).
    """
    # Marks in a request the header that comes from the jar
    _EXTENSION = "wapiti_cookies"

    def __init__(self, jar: Optional[CookieJar] = None):
        # An empty jar is false: it must be kept, its owner reads the cookies in it
        self.jar = CookieJar() if jar is None else jar

    @staticmethod
    def unused_jar() -> CookieJar:
        """A jar refusing the cookies of every response."""
        return CookieJar(policy=DefaultCookiePolicy(allowed_domains=[]))

    async def store(self, response: httpx.Response):
        """Response hook: keep the cookies set by the response."""
        request = response.request
        self.jar.extract_cookies(  # type: ignore
            SetCookieHeaders(response), UrllibRequest(str(request.url), method=request.method)
        )

    async def send(self, request: httpx.Request):
        """Request hook: add the cookies of the jar, unless the request already has a Cookie header."""
        current = raw_header(request.headers, "cookie")
        if current is not None:
            if current != request.extensions.get(self._EXTENSION):
                return
            # The same request sent again by an HTTP authentication: the first response may have set cookies
            del request.headers["cookie"]
        self.set_cookie_header(request)

    def set_cookie_header(self, request: httpx.Request):
        """Add the cookies that the jar holds for the URL of a request which has no Cookie header."""
        # The URL can hold the raw target of an attack (/app/../x): parsing it again removes the dot segments, as
        # browsers do to choose the cookies
        urllib_request = UrllibRequest(str(httpx.URL(str(request.url))), method=request.method)
        self.jar.add_cookie_header(urllib_request)
        cookies = urllib_request.get_header("Cookie")
        if cookies is not None:
            value = header_bytes(cookies)
            # Same place as when httpx wrote it: before the headers it adds to describe the body. Without a body,
            # "Content-Length: 0" is among the first headers and Cookie is the last one.
            has_body = raw_header(request.headers, "content-length") != b"0"
            before = (b"content-length", b"transfer-encoding") if has_body else ()
            set_raw_header(request.headers, "Cookie", value, before)
            request.extensions = {**request.extensions, self._EXTENSION: value}


def jar_domain(host: str) -> str:
    """The domain to give in a CookieJar to a cookie a browser or the proxy stored for host.

    http.cookiejar never sends a cookie of a dotless host (localhost, intranet, [::1]) unless its domain is
    host.local, see jsoncookie.cookie_domain. Other hosts get a leading dot as before.
    """
    host = host.lstrip(".")
    if ":" in host and not host.startswith("["):
        # The proxy gives IPv6 addresses without brackets
        host = f"[{host}]"
    if "." not in host:
        return cookie_domain(host)
    return "." + host


def _jar_port(host: str, port: int) -> Optional[str]:
    """The port restricting a cookie of the proxy jar, None when the cookie must be sent whatever the port.

    Port 0 is how the proxy jar stores cookies given without a port. http.cookiejar cannot read the port of an
    IPv6 address ([::1]:8080): restricting the port there would keep the cookie from ever being sent.
    """
    if not port or ":" in host:
        return None
    return str(port)


def headless_cookies_to_cookiejar(headless_cookies: List[Dict]) -> CookieJar:
    cookie_jar = CookieJar()
    for cookie_dict in headless_cookies:
        # cookie_dict looks like this
        # [
        #   {
        #     'name': 'ASP.NET_SessionId',
        #     'value': 'fvej0j45uu212l55yen4bpff',
        #     'path': '/',
        #     'domain': 'testaspnet.vulnweb.com',
        #     'secure': False,
        #     'httpOnly': True
        #   }
        # ]
        hostname = cookie_dict["domain"]
        cookie = Cookie(
            version=0,
            name=cookie_dict["name"],
            value=cookie_dict["value"],
            port=cookie_dict.get("port"),
            port_specified=False,
            domain=jar_domain(hostname),
            domain_specified=True,
            domain_initial_dot=False,
            path=cookie_dict["path"],
            path_specified=True,
            secure=cookie_dict["secure"],
            expires=None,
            discard=True,
            comment=None,
            comment_url=None,
            rest={'HttpOnly': cookie_dict["httpOnly"]},
            rfc2109=False
        )
        cookie_jar.set_cookie(cookie)

    return cookie_jar


def mitm_jar_to_cookiejar(cookies: dict) -> CookieJar:
    cookie_jar = CookieJar()
    for scope in cookies:
        hostname: str
        port: int
        path: str

        hostname, port, path = scope
        for key, value in cookies[scope].items():
            cookie = Cookie(
                version=0,
                name=key,
                value=value,
                port=_jar_port(hostname, port),
                port_specified=False,
                domain=jar_domain(hostname),
                domain_specified=True,
                domain_initial_dot=False,
                path=path,
                path_specified=True,
                # we force `secure` to false because httpx handles cookies differently than firefox headless
                # and we want to have them no matter what
                secure=False,
                expires=None,
                discard=True,
                comment=None,
                comment_url=None,
                rest={'HttpOnly': None},
                rfc2109=False
            )
            cookie_jar.set_cookie(cookie)
    return cookie_jar
