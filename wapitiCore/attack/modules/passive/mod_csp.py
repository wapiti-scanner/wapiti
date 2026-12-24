# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2020-2026 Nicolas Surribas
# Copyright (C) 2021-2025 Cyberwatch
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

import json
import re
from typing import Generator, Any

from wapitiCore.attack.modules.passive.base import PassiveModule
from wapitiCore.model.vulnerability import VulnerabilityInstance
from wapitiCore.net import Request, Response
from wapitiCore.net.csp_utils import (
    csp_header_to_dict,
    CSP_CHECK_LISTS,
    CSP_META_IGNORED_DIRECTIVES,
    check_policies_values,
    find_unknown_directives,
    find_unsafe_script_directives,
    get_enforced_csp_meta,
    split_csp_header,
)
from wapitiCore.parsers.html_parser import Html
from wapitiCore.definitions.csp import CspFinding
from wapitiCore.main.log import log_red
from wapitiCore.language.vulnerability import LOW_LEVEL, MEDIUM_LEVEL

MSG_NO_CSP = "CSP is not set for URL: {0}"
MSG_CSP_MISSING = "CSP attribute \"{0}\" is missing for URL: {1}"
MSG_CSP_UNSAFE = "CSP \"{0}\" value is not safe for URL: {1}"
MSG_CSP_UNKNOWN = "CSP directive \"{0}\" is unknown or misspelled for URL: {1}"
MSG_CSP_META_IGNORED = (
    "CSP attribute \"{0}\" is missing for URL: {1} "
    "(the policy is set by a <meta> tag, where browsers ignore this directive: send it as an HTTP header)"
)

# Nonces and hashes rotate on every response; they must not turn one policy into a
# distinct posture per page, otherwise every crawled page would re-report the same
# CSP weakness.
_CSP_DYNAMIC_TOKEN = re.compile(r"'(?:nonce-[^']*|sha(?:256|384|512)-[^']*)'", re.IGNORECASE)


def csp_posture(csp_value: str, from_meta: bool = False) -> str:
    """Return a canonical, dynamic-free fingerprint of a CSP header for deduplication.

    Two responses whose policies are equivalent (modulo token ordering and per-request
    nonces/hashes) share the same posture and are reported once; a genuinely different
    policy served elsewhere on the site is a distinct posture and reported separately.
    """
    without_dynamic = _CSP_DYNAMIC_TOKEN.sub("", csp_value.lower())
    # Keep every value attached to the directive that declares it: sorting the header as a
    # single token bag makes two different policies collide as soon as they happen to share
    # the same tokens, which then hides a genuinely different posture from deduplication.
    # Several policies are enforced separately: each one has its own fingerprint, in any order.
    # Values are only reordered inside their own directive. A structured serialization is
    # used because joining tokens with spaces would merge a value that itself contains
    # spaces with its neighbours, so distinct source lists could fingerprint the same.
    policies = [csp_header_to_dict(without_dynamic)] if from_meta else split_csp_header(without_dynamic)
    fingerprints = {
        json.dumps(
            [[directive, sorted(values)] for directive, values in sorted(directives.items())],
            separators=(",", ":"),
        )
        for directives in policies
    }
    return ",".join(sorted(fingerprints)) or "[]"


class ModuleCsp(PassiveModule):
    """
    Passively evaluates the security level of Content Security Policies in HTTP responses.
    """
    name = "csp"

    def analyze(self, request: Request, response: Response) -> Generator[VulnerabilityInstance, Any, None]:
        """
        Analyzes an HTTP response for Content Security Policy (CSP) headers.
        """
        if "text/html" not in response.type:
            return

        csp_header_value = response.headers.get("Content-Security-Policy")
        from_meta = False
        if not csp_header_value:
            # Static sites often deliver their policy through <meta http-equiv="Content-Security-Policy">
            csp_header_value = get_enforced_csp_meta(Html(response.content, request.url))
            from_meta = bool(csp_header_value)

        # Distinct CSP configurations across the site are distinct postures: each is
        # reported once (LIMIT), instead of only the first crawled page (was per-netloc).
        posture = csp_posture(csp_header_value or "", from_meta)
        if from_meta:
            # The same policy has a different effect in a <meta> tag (some directives are ignored)
            posture = "meta:" + posture

        if not csp_header_value:
            identifier = (request.netloc, "CSP", "Missing", posture)

            if self.should_report(identifier, CspFinding):
                log_red(MSG_NO_CSP.format(request.url))
                yield VulnerabilityInstance(
                    finding_class=CspFinding,
                    request=request,
                    response=response,
                    info=MSG_NO_CSP.format(request.url),
                    severity=LOW_LEVEL,
                )
        else:
            if from_meta:
                csp_dict = csp_header_to_dict(csp_header_value)
                for directive in CSP_META_IGNORED_DIRECTIVES:
                    csp_dict.pop(directive, None)
                policies = [csp_dict]
            else:
                policies = split_csp_header(csp_header_value)

            # A dict rather than a set, to keep the order of the directives
            for directive in dict.fromkeys(name for policy in policies for name in find_unknown_directives(policy)):
                identifier = (request.netloc, directive, "Unknown", posture)
                if self.should_report(identifier, CspFinding):
                    info = MSG_CSP_UNKNOWN.format(directive, request.url)
                    log_red(info)
                    yield VulnerabilityInstance(
                        finding_class=CspFinding,
                        request=request,
                        response=response,
                        info=info,
                        severity=LOW_LEVEL,
                    )

            for policy_name in CSP_CHECK_LISTS:
                result = check_policies_values(policy_name, policies)

                findings = []
                severity = LOW_LEVEL  # Default severity

                if result == -1:  # Policy is missing
                    if from_meta and policy_name in CSP_META_IGNORED_DIRECTIVES:
                        findings.append((policy_name, MSG_CSP_META_IGNORED.format(policy_name, request.url)))
                    else:
                        findings.append((policy_name, MSG_CSP_MISSING.format(policy_name, request.url)))
                    if policy_name in ["script-src", "object-src", "base-uri", "frame-ancestors"]:
                        severity = MEDIUM_LEVEL
                elif result == 0:
                    # Name the directives really at fault: script-src-elem and script-src-attr override script-src
                    unsafe_directives = [policy_name]
                    if policy_name == "script-src":
                        unsafe_directives = dict.fromkeys(
                            name for policy in policies for name in find_unsafe_script_directives(policy)
                        )
                    findings.extend(
                        (directive, MSG_CSP_UNSAFE.format(directive, request.url)) for directive in unsafe_directives
                    )
                    if policy_name in ["script-src", "object-src"]:
                        severity = MEDIUM_LEVEL

                for directive, info in findings:
                    identifier = (request.netloc, directive, "Unsafe" if result == 0 else "Missing", posture)
                    if self.should_report(identifier, CspFinding):
                        log_red(info)
                        yield VulnerabilityInstance(
                            finding_class=CspFinding,
                            request=request,
                            response=response,
                            info=info,
                            severity=severity,
                        )
