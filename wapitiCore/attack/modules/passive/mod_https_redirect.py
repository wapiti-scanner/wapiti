#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2023-2024 Cyberwatch
# Copyright (C) 2025-2026 Nicolas Surribas
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301 USA
from typing import Generator, Any

from wapitiCore.attack.modules.passive.base import PassiveModule
from wapitiCore.net import Request
from wapitiCore.net.web import urlparse
from wapitiCore.net.response import Response
from wapitiCore.model.vulnerability import VulnerabilityInstance
from wapitiCore.definitions.https_redirect import HstsFinding
from wapitiCore.language.vulnerability import LOW_LEVEL, MEDIUM_LEVEL
from wapitiCore.main.log import log_orange, log_red


class ModuleHttpsRedirect(PassiveModule):
    """Check for HTTPS redirections on sensitive HTTP requests."""
    name = "https_redirect"

    MSG_SENSITIVE = "Sensitive data ({reason}) was sent over an unencrypted HTTP connection to {url}. "
    MSG_SENSITIVE_NO_REDIRECT = MSG_SENSITIVE + "The server did not enforce HTTPS."
    MSG_SENSITIVE_REDIRECT_TO_HTTPS = (
            MSG_SENSITIVE +
            "The server redirected to an HTTPS URL, but the initial data and the redirection were exposed."
    )
    MSG_SENSITIVE_REDIRECT_TO_HTTP = MSG_SENSITIVE + (
        "The server redirected, but not to an HTTPS URL, leaving the initial data and the redirection exposed."
    )
    MSG_REASON_REQUEST_COOKIES = "cookie in the request"
    MSG_REASON_AUTHORIZATION = "authorization header"
    MSG_REASON_REQUEST_GET = "GET parameters"
    MSG_REASON_RESPONSE_COOKIES = "cookie in the response"

    MSG_INFO_NO_REDIRECT = "No HTTPS redirection for this host. All HTTP requests are served in clear text."

    def _get_sensitive_reason(self, request: Request, response: Response) -> str:
        """
        Returns the most important reason why a request or response is considered sensitive
        as a string.
        """
        if bool(response.headers.get("Set-Cookie")):
            return self.MSG_REASON_RESPONSE_COOKIES
        if bool(request.headers.get("Cookie")):
            return self.MSG_REASON_REQUEST_COOKIES
        # A body is sensitive whatever the method: PUT and PATCH requests
        # from an API description carry data just like POST ones.
        if request.post_params or request.file_params:
            return f"{request.method} data"
        if bool(request.get_params):
            return self.MSG_REASON_REQUEST_GET
        # Credentials in an Authorization header (Basic, Bearer...) are
        # sensitive too, but checked last: alerts are deduplicated by host
        # and reason, so reporting it first would hide the other findings
        # of every request carrying it. An operator header (-H) or
        # --auth-user only shows in the headers really sent.
        sent_headers = request.sent_headers if request.sent_headers is not None else request.headers
        if sent_headers.get("Authorization", "").strip():
            return self.MSG_REASON_AUTHORIZATION

        return ""

    def analyze(self, request: Request, response: Response) -> Generator[VulnerabilityInstance, Any, None]:
        """
        Analyze an HTTP request/response for HTTPS redirection issues.
        """
        if request.scheme != "http":
            return

        host = urlparse(request.url).netloc
        sensitive_reason = self._get_sensitive_reason(request, response)

        if sensitive_reason:
            if response.is_redirect and urlparse(response.redirection_url).scheme == "https":
                finding_type = "redirect_to_https"
            elif response.is_redirect:
                finding_type = "redirect_to_http"
            else:
                finding_type = "no_redirect"

            identifier = (host, sensitive_reason, finding_type)
            if self.should_report(identifier, HstsFinding):
                # Report the vulnerability based on the type of redirection
                if finding_type == "redirect_to_https":
                    full_info = self.MSG_SENSITIVE_REDIRECT_TO_HTTPS.format(reason=sensitive_reason, url=request.url)
                    severity = MEDIUM_LEVEL
                elif finding_type == "redirect_to_http":
                    full_info = self.MSG_SENSITIVE_REDIRECT_TO_HTTP.format(reason=sensitive_reason, url=request.url)
                    severity = LOW_LEVEL
                else:  # "no_redirect"
                    full_info = self.MSG_SENSITIVE_NO_REDIRECT.format(reason=sensitive_reason, url=request.url)
                    severity = MEDIUM_LEVEL

                log_red(full_info)
                yield VulnerabilityInstance(
                    finding_class=HstsFinding,
                    request=request,
                    response=response,
                    info=full_info,
                    severity=severity,
                )
        elif "html" in response.headers.get("content-type", "html").lower():
            # A safe redirect to HTTPS is not a finding: test it before should_report() so it
            # neither consumes the host occurrence nor counts as a suppressed alert.
            if not response.is_redirect or urlparse(response.redirection_url).scheme != "https":
                if self.should_report(host, HstsFinding):
                    log_orange(f"Host {host} serves HTTP content without redirecting to HTTPS.")
                    yield VulnerabilityInstance(
                        finding_class=HstsFinding,
                        request=request,
                        response=response,
                        info=self.MSG_INFO_NO_REDIRECT,
                        severity=LOW_LEVEL,
                    )
