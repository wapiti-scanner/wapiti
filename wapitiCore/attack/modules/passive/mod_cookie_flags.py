# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2025-2026 Nicolas Surribas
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
from typing import Generator, Any, List, Tuple

from wapitiCore.attack.modules.passive.base import PassiveModule
from wapitiCore.model.vulnerability import VulnerabilityInstance
from wapitiCore.net.web import urlparse
from wapitiCore.net import Request, Response
from wapitiCore.definitions.secure_cookie import SecureCookieFinding
from wapitiCore.definitions.http_only import HttpOnlyFinding
from wapitiCore.main.log import log_red
from wapitiCore.language.vulnerability import LOW_LEVEL

INFO_COOKIE_HTTPONLY = "HttpOnly flag is not set on the cookie '{0}' set at '{1}'"
INFO_COOKIE_SECURE = "Secure flag is not set on the cookie: '{0}' set at '{1}'"


def _get_cookies_from_response(response: Response) -> List[Tuple[str, str, bool, bool]]:
    """
    Helper to extract Cookie objects from the 'Set-Cookie' headers of a response.
    This part might need specific implementation depending on your Response object structure.
    For now, let's assume a simplified parsing.
    """
    cookies_list = []
    set_cookie_headers = response.headers.get_list("set-cookie")

    for header_value in set_cookie_headers:
        # Basic parsing of the Set-Cookie header string
        # Example: "session_id=abc123; Path=/; HttpOnly; Domain=example.com; Expires=..."
        parts = header_value.split(";")

        # First part is name=value
        name_value_pair = parts[0].strip().split("=", 1)
        if len(name_value_pair) != 2:
            log_red(f"Could not parse cookie name/value from '{header_value}'")
            continue

        name = name_value_pair[0].strip()

        # Initialize cookie attributes
        domain = ""
        # path = "/"
        secure = False
        httponly = False

        # Parse other attributes the way browsers do (RFC 6265bis, section
        # 5.6): an attribute is a name, optionally followed by "=" and a
        # value, with surrounding whitespace ignored. Secure and HttpOnly
        # are set by the presence of the attribute name alone, whatever
        # value follows it ("Secure=true" and even "secure=false" both set
        # the flag), so matching the whole part against "secure" reported
        # cookies browsers treat as protected.
        for part in parts[1:]:
            attr_name, _, attr_value = part.partition("=")
            attr_name = attr_name.strip().lower()
            attr_value = attr_value.strip()

            # The RFC ignores an attribute whose value is over 1024 bytes
            if len(attr_value.encode(errors="replace")) > 1024:
                continue

            if attr_name == "secure":
                secure = True
            elif attr_name == "httponly":
                httponly = True
            elif attr_name == "domain":
                # Browsers lowercase the domain and ignore one leading dot,
                # so "Domain=.Example.COM" and "Domain=example.com" are the
                # same cookie for de-duplication.
                domain = attr_value.removeprefix(".").lower()

        # Determine the effective domain for the cookie.
        # If no domain is explicitly set in the cookie, it defaults to the request's host.
        if not domain:
            domain = urlparse(response.url).hostname

        cookies_list.append((name, domain, secure, httponly))

    return cookies_list


class ModuleCookieFlags(PassiveModule):
    """
    Passively evaluates the security of cookies present in HTTP responses.
    """

    name = "cookieflags"

    def analyze(
        self, request: Request, response: Response
    ) -> Generator[VulnerabilityInstance, Any, None]:
        """
        Analyzes an HTTP response for insecure cookie flags.
        """
        cookies_from_response = _get_cookies_from_response(response)

        for (
            cookie_name,
            cookie_domain,
            secure_flag,
            httponly_flag,
        ) in cookies_from_response:
            # HttpOnly check
            if not httponly_flag:
                identifier = (cookie_name, cookie_domain, "HttpOnly")
                if self.should_report(identifier, HttpOnlyFinding):
                    log_red(INFO_COOKIE_HTTPONLY.format(cookie_name, request.url))
                    yield VulnerabilityInstance(
                        finding_class=HttpOnlyFinding,
                        request=request,
                        response=response,
                        info=INFO_COOKIE_HTTPONLY.format(cookie_name, request.url),
                        severity=LOW_LEVEL,  # HttpOnly is generally Low severity
                    )

            # Secure flag check
            if not secure_flag:
                identifier = (cookie_name, cookie_domain, "Secure")
                if self.should_report(identifier, SecureCookieFinding):
                    log_red(INFO_COOKIE_SECURE.format(cookie_name, request.url))
                    yield VulnerabilityInstance(
                        finding_class=SecureCookieFinding,
                        request=request,
                        response=response,
                        info=INFO_COOKIE_SECURE.format(cookie_name, request.url),
                        severity=LOW_LEVEL,  # Secure Flag is also Low severity
                    )
