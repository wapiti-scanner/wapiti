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
from typing import Dict, Optional, TYPE_CHECKING
from urllib.parse import urlparse
from dataclasses import dataclass
from http.cookiejar import CookieJar

from wapitiCore.net import Request

if TYPE_CHECKING:
    from wapitiCore.net.scope import Scope

# Keep a reasonably modern Firefox UA by default to avoid being blocked by sites
# rejecting very old browsers. Users can still override it via configuration.
DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"


@dataclass
class HttpCredential:
    username: str
    password: str
    method: str = "basic"
    # True when taken from the userinfo of the base URL instead of --auth-user:
    # such credentials must not abort the scan on a 403/404 base URL, see check_http_auth
    from_url: bool = False


MAX_PAGE_SIZE = 2097152


@dataclass
class FormCredential:
    username: str
    password: str
    url: str


@dataclass
class RawCredential:
    data: str
    url: str
    enctype: Optional[str] = None


@dataclass
class CrawlerConfiguration:
    base_request: Request
    timeout: float = 10.0
    secure: bool = False
    compression: bool = True
    user_agent: str = DEFAULT_UA
    proxy: Optional[str] = None
    http_credential: Optional[HttpCredential] = None
    cookies: Optional[CookieJar] = None
    stream: bool = False
    headers: Optional[dict] = None
    drop_cookies: bool = False
    # Scan scope: redirects leaving both the requested host and this scope are not followed
    scope: Optional["Scope"] = None
    # Bytes kept from a response body once decompressed (the rest is not read), 0 for no limit
    max_page_size: int = MAX_PAGE_SIZE

    def browser_http_credentials(self) -> Optional[Dict[str, str]]:
        """The HTTP credentials in the shape Playwright's new_context() expects, None if there are none.

        The origin is the target itself, so the browser only answers a
        credential challenge from that origin and never sends them to
        another host. Without this the headless browser gets a 401 on a
        target protected by HTTP authentication, whether the credentials
        came from --auth-user or from the userinfo of the base URL.
        """
        if not self.http_credential:
            return None
        parts = urlparse(self.base_request.url)
        return {
            "username": self.http_credential.username,
            "password": self.http_credential.password,
            "origin": f"{parts.scheme}://{parts.netloc}",
        }

    def for_third_party(self, url: str) -> "CrawlerConfiguration":
        """Configuration for requests to a host which is not the target (databases, endpoints, crash reports).

        The headers (-H, --jwt, --cookie-value), cookies and HTTP credentials of the scan are meant for the target:
        they are left out. Network settings (proxy, timeout, certificate check, page size limit) and the user agent
        are kept.
        """
        return CrawlerConfiguration(
            Request(url),
            timeout=self.timeout,
            user_agent=self.user_agent,
            secure=self.secure,
            proxy=self.proxy,
            max_page_size=self.max_page_size,
        )
