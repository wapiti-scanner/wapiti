#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2023 Nicolas SURRIBAS
# Copyright (C) 2023-2024 Cyberwatch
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
from urllib.parse import urlunparse
from typing import Iterable, List, Optional, Set, Tuple, Union

from tld import get_fld
from tld.exceptions import TldDomainNotFound

from wapitiCore.net import Request
from wapitiCore.net.web import ascii_hostname, urlparse


def _canonical_url(url: str) -> str:
    """The form of a URL that scope comparisons are made on.

    A Request is already normalized (scheme and hostname lowercased, default
    port dropped), but a raw string checked against the scope is not: the
    headless explorer passes the Location header as is, so a redirect to
    http://host:80/app/x or http://HOST/app/x used to be treated as out of
    scope and blanked. Putting the string in the same form (scheme/host
    case, IDNA form, no default port) makes both spellings give the same
    answer. The path and the query are left exactly as they are."""
    parts = urlparse(url)
    try:
        port = parts.port
    except ValueError:
        # Malformed port: kept as written, such a URL matches nothing else
        return urlunparse(parts)
    if (parts.scheme, port) in (("http", 80), ("https", 443)):
        parts = parts._replace(netloc=parts.netloc.rsplit(":", 1)[0])
    return urlunparse(parts)


def is_same_domain(url: str, request: Request) -> bool:
    url_parts = urlparse(url)
    try:
        # Through urlparse: the hostname is in the same form as the one of the request
        return get_fld(urlunparse(url_parts)) == get_fld(request.url)
    except TldDomainNotFound:
        # Internal domain of IP
        # Check hostname instead of netloc to allow other ports
        return url_parts.hostname == request.hostname


class Scope:
    def __init__(self, base_request: Request, scope: str):
        self._scope: str = scope
        self._base_request: Request = base_request

    @property
    def name(self) -> str:
        return self._scope

    def check(self, resource: Union[Request, str]) -> bool:

        checked = None

        if not resource:
            return False

        # Both writings of the same URL (case of the scheme/host, IDNA form,
        # explicit default port) must give the same answer, whether the
        # resource is a Request or a plain string such as a Location header
        # or the login URL given by the operator. A string that cannot be
        # parsed at all (a malformed IPv6 host in a Location header, say)
        # is out of scope rather than an exception for the caller: the
        # target must not be able to break the check with a bad redirect.
        try:
            url = _canonical_url(resource.url if isinstance(resource, Request) else resource)
        except ValueError:
            return False

        if self._scope == "punk":
            # Life is short
            checked = True

        elif self._scope == "domain":
            try:
                checked = is_same_domain(url, self._base_request)
            except ValueError:
                # No registrable domain to compare (about:blank, javascript:...)
                return False

        elif self._scope == "subdomain":
            checked = urlparse(url).hostname == self._base_request.hostname

        elif self._scope == "folder":
            # The base request is already normalized, no canonical form needed
            base_path = self._base_request.path
            # The base URL is a folder prefix, not a plain string prefix:
            # http://perdu.com must not match http://perdu.com.evil.com/ or
            # http://perdu.com@evil.com/, and .../subdir must not match
            # .../subdir2/ or .../subdir-evil/. The character following the
            # prefix has to end the host/path segment (or the base already
            # ends with a slash, or the URL is the base itself).
            checked = url == base_path or (
                url.startswith(base_path)
                and (
                    base_path.endswith("/")
                    or url[len(base_path)] in "/?#;"
                )
            )

        elif self._scope == "page":
            checked = url.split("?")[0] == self._base_request.path

        # URL
        if checked is None:
            checked = url == self._base_request.url
        return checked

    def check_host(self, hostname: str) -> bool:
        """Tells if some URLs of the given host may be in the scope."""
        if self._scope == "punk":
            return True

        if self._scope == "domain":
            # An IPv6 address (as httpx2 and mitmproxy give it) needs its brackets back in a URL
            netloc = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
            return is_same_domain(f"https://{netloc}/", self._base_request)

        return ascii_hostname(hostname.lower()) == (self._base_request.hostname or "").lower()

    def filter(self, resources: Iterable[Union[Request, str]]) -> Set[Union[Request, str]]:
        return {resource for resource in resources if self.check(resource)}


def wildcard_translate(pattern: str) -> re.Pattern:
    """Translate a wildcard PATTERN to a regular expression object that must be used with the 'match' function.

    This is largely inspired by fnmatch.translate.
    """

    res = ''
    for char in pattern:
        res += r'.*' if char == '*' else re.escape(char)
    return re.compile(r'(?ms)' + res + r'\Z')


def literal_translate(url: str) -> re.Pattern:
    """Translate a URL to a regular expression object matching this exact URL and nothing else.

    To be used for URLs which are not given by the operator (found on the target for example):
    a wildcard character in such URL must not be interpreted.
    """
    return re.compile(re.escape(url) + r'\Z')


def split_exclusions(excluded_urls: Optional[list]) -> Tuple[List[re.Pattern], set]:
    """Sort the resources to skip between the patterns to match URLs against and the Request objects.

    A string may contain wildcards, a compiled pattern is used as is and a Request is to be compared to requests."""
    patterns = []
    requests = set()
    for exclusion in excluded_urls if isinstance(excluded_urls, list) else []:
        if isinstance(exclusion, str):
            patterns.append(wildcard_translate(exclusion))
        elif isinstance(exclusion, re.Pattern):
            patterns.append(exclusion)
        elif isinstance(exclusion, Request):
            requests.add(exclusion)
    return patterns, requests
