# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2021-2023 Nicolas Surribas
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
from typing import Dict, List

from wapitiCore.parsers.html_parser import Html
from wapitiCore.net.response import Response


# Only ASCII whitespace separates the parts of a policy: str.split() and \s also accept others like the no-break space
# https://infra.spec.whatwg.org/#ascii-whitespace
ASCII_WHITESPACE_REGEX = re.compile(r"[\t\n\f\r ]+")

# A directive name is a sequence of ASCII letters, digits and dashes.
# Anything else (e.g. a value left orphan by a misplaced semicolon) is not a directive.
DIRECTIVE_NAME_REGEX = re.compile(r"^[a-z0-9-]+$")

# Keywords are only keywords when they are single-quoted: an unquoted `self` or `none` is a
# host-source (a host literally named "self"), so the quotes are part of the expected values.
CSP_CHECK_LISTS = {
    # As default-src is the fallback directive we may want to avoid those duplicates in the future
    "default-src": ["'unsafe-inline'", "data:", "'unsafe-eval'"],
    "script-src": ["'unsafe-inline'", "data:", "'unsafe-eval'"],
    "object-src": ["'none'"],
    "base-uri": ["'none'", "'self'"],
    "frame-ancestors": ["'none'", "'self'"],
    "form-action": ["'none'", "'self'"],
}

# Directives that do NOT fall back to default-src when they are omitted.
# default-src only acts as a fallback for the fetch directives; document and
# navigation directives (base-uri, frame-ancestors, form-action, ...) have no fallback.
CSP_NO_FALLBACK_DIRECTIVES = {"base-uri", "frame-ancestors", "form-action"}

# Every directive name defined by the CSP specification (Level 3), plus a few
# widely-encountered deprecated ones. Used to flag unknown or misspelled directives.
CSP_DIRECTIVES = {
    # Fetch directives
    "child-src", "connect-src", "default-src", "font-src", "frame-src",
    "img-src", "manifest-src", "media-src", "object-src", "prefetch-src",
    "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr", "worker-src",
    # Document directives
    "base-uri", "sandbox",
    # Navigation directives
    "form-action", "frame-ancestors", "navigate-to",
    # Reporting directives
    "report-uri", "report-to",
    # Directives without a source list
    "block-all-mixed-content", "upgrade-insecure-requests",
    "require-trusted-types-for", "trusted-types", "require-sri-for",
    # Deprecated but still encountered in the wild
    "referrer", "reflected-xss", "disown-opener", "plugin-types",
}

# A nonce or a hash as defined by the CSP grammar, once lowercased. A malformed one (an empty nonce, a template
# placeholder left as is...) is ignored by browsers.
NONCE_OR_HASH_REGEX = re.compile(r"^'(?:nonce|sha(?:256|384|512))-[a-z0-9+/_-]+={0,2}'$")

# A source matching any host: a scheme alone (https:) or a host made of a lone wildcard (*, https://*, *:443...).
# A path after the wildcard (*/x.js) restricts nothing, as an attacker chooses the paths of their own server.
# Chrome and Safari accept a query string or a fragment after the path, and ignore it.
# In the specification ws: also matches the http: and https: URLs, and wss: the https: ones. Safari follows it, Chrome
# and Firefox do not:
# https://www.w3.org/TR/CSP3/#match-schemes
BROAD_SOURCE_REGEX = re.compile(r"(?:https?|wss?):|(?:(?:https?|wss?)://)?\*(?::(?:\*|[0-9]+))?(?:/.*)?")

# Directives deciding which scripts can run, with the values making each of them unsafe.
# script-src-elem governs the <script> elements and script-src-attr the inline event handlers, each overriding
# script-src when present. Only the values that mean something in the directive are listed: 'unsafe-eval' is only
# read from script-src, and scheme or host sources mean nothing in script-src-attr.
# The sources matching any host are found by is_broad_source.
CSP_SCRIPT_DIRECTIVES = {
    "script-src": CSP_CHECK_LISTS["script-src"],
    "script-src-elem": ["'unsafe-inline'", "data:"],
    "script-src-attr": ["'unsafe-inline'"],
}

CSP_HEADERS = {"content-security-policy", "x-content-security-policy", "x-webkit-csp"}

# Directives that browsers ignore when the policy is delivered through a <meta> tag.
# https://www.w3.org/TR/CSP3/#meta-element
CSP_META_IGNORED_DIRECTIVES = {"frame-ancestors", "report-uri", "sandbox"}


def has_csp_header(response: Response):
    headers = {header.lower() for header in response.headers}
    if CSP_HEADERS & headers:
        return True

    return False


def has_csp_meta(page: Html):
    for meta_http in page.soup.find_all("meta", attrs={"http-equiv": True}):
        if meta_http["http-equiv"].lower().strip() in CSP_HEADERS:
            return True

    return False


def get_csp_header(response: Response) -> str:
    for header in CSP_HEADERS:
        if header in response.headers:
            return response.headers[header]
    return ""


def get_csp_meta(page: Html) -> str:
    for meta_http in page.soup.find_all("meta", attrs={"http-equiv": True, "content": True}):
        for header in CSP_HEADERS:
            if meta_http["http-equiv"].lower().strip() == header:
                return meta_http["content"]

    return ""


def get_enforced_csp_meta(page: Html) -> str:
    """Return the policy of the first <meta http-equiv="Content-Security-Policy"> tag a browser would enforce.

    Only the standard name is honored in a <meta> tag (no Report-Only, no X- prefixed variant),
    and a tag placed in the <body> is ignored by browsers.
    """
    for meta_http in page.soup.find_all("meta", attrs={"http-equiv": True, "content": True}):
        if meta_http["http-equiv"].lower().strip() != "content-security-policy":
            continue

        if meta_http.find_parent("body") is not None:
            continue

        return meta_http["content"]

    return ""


def get_csp(response):
    for header in CSP_HEADERS:
        if header in response.headers:
            return response.headers[header]

    for meta_http in response.soup.find_all("meta", attrs={"http-equiv": True, "content": True}):
        for header in CSP_HEADERS:
            if meta_http["http-equiv"].lower().strip() == header:
                return meta_http["content"]

    return ""


def csp_header_to_dict(header):
    """Parse a single policy into a dict mapping each directive name (lowercase) to its list of values.

    Values are returned as written, quotes included, so that the `'self'` keyword can be told
    apart from a host named `self`.

    https://www.w3.org/TR/CSP3/#parse-serialized-policy
    """
    csp_dict = {}

    for policy_string in header.split(";"):
        if not policy_string.isascii():
            # Browsers ignore the whole directive, not only the value with the unexpected character
            continue

        # Quotes don't group words: the value is split on every whitespace
        parts = [part for part in ASCII_WHITESPACE_REGEX.split(policy_string) if part]
        if not parts:
            # We reached the end or an empty segment
            continue

        # Directive names are case-insensitive
        policy_name = parts[0].lower()
        if not DIRECTIVE_NAME_REGEX.match(policy_name):
            # Malformed segment (e.g. a value orphaned by a misplaced semicolon)
            continue

        if policy_name in csp_dict:
            # Browsers keep the first occurrence of a directive and ignore the following ones
            continue

        # The list is empty for a directive without a value (e.g. upgrade-insecure-requests)
        csp_dict[policy_name] = parts[1:]

    return csp_dict


def split_csp_header(header: str) -> List[Dict[str, List[str]]]:
    """Parse every policy of a CSP header, each one into its own dict.

    A header sent several times is received as a single value joined with commas. A comma always ends a policy
    as it can't be used in a value: https://www.w3.org/TR/CSP3/#parse-response-csp
    See read_csp_meta for the policies of a <meta> tag."""
    return [policy for part in header.split(",") if (policy := csp_header_to_dict(part))]


def read_csp_meta(content: str) -> List[List[Dict[str, List[str]]]]:
    """Return the lists of policies that browsers can read in a <meta> tag.

    The specification and Firefox see a single policy, where a comma is part of a value. Chromium and WebKit split it
    on commas like a header. The page is only protected when it is with both readings."""
    readings = [[csp_header_to_dict(content)]]
    if "," in content:
        readings.append(split_csp_header(content))
    return readings


def least_safe_reading(policy_name, readings):
    """Return the list of policies protecting the least the given element"""
    return min(readings, key=lambda policies: check_policies_values(policy_name, policies))


def is_broad_source(value: str) -> bool:
    """Check if a value of a source list, in lowercase, allows any host"""
    return BROAD_SOURCE_REGEX.fullmatch(value) is not None


def ignore_neutralized_values(values, for_scripts=False):
    """Return the lowercase values of a source list without the ones browsers ignore because of the other values.

    - 'unsafe-inline' is ignored next to a nonce or a hash (it is there for browsers only supporting CSP 1)
    - for scripts, 'strict-dynamic' disables 'unsafe-inline' as well as the scheme and host sources

    https://www.w3.org/TR/CSP3/#allow-all-inline
    https://www.w3.org/TR/CSP3/#strict-dynamic-usage
    """
    values = [value.lower() for value in values]
    ignored = set()
    if any(NONCE_OR_HASH_REGEX.match(value) for value in values):
        ignored = {"'unsafe-inline'"}
    if for_scripts and "'strict-dynamic'" in values:
        ignored = {"'unsafe-inline'", "data:"}
        values = [value for value in values if not is_broad_source(value)]

    return [value for value in values if value not in ignored]


def find_unsafe_script_directives(csp_dict):
    """Return the names of the directives allowing unsafe scripts.

    script-src is evaluated from default-src when it is omitted, as browsers do."""
    unsafe_directives = []
    for directive, unsafe_values in CSP_SCRIPT_DIRECTIVES.items():
        values = csp_dict.get(directive)
        if values is None and directive == "script-src":
            values = csp_dict.get("default-src")

        effective_values = ignore_neutralized_values(values or [], for_scripts=True)
        if any(value in unsafe_values for value in effective_values) or (
            directive != "script-src-attr" and any(is_broad_source(value) for value in effective_values)
        ):
            unsafe_directives.append(directive)

    return unsafe_directives


def check_policy_values(policy_name, csp_dict):
    """
    This function return the status of the tested element in the CSP as an int. Possible values:
    -1 : the element is missing in the CSP
    0  : the element is set, but his value is not secure
    1  : the element is set and his value is secure
    """

    # The HTTP CSP "default-src" directive serves as a fallback for the other CSP fetch directives only.
    # https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/default-src
    # Document/navigation directives (base-uri, frame-ancestors, form-action) have no fallback.
    if policy_name in csp_dict:
        policy_values = csp_dict[policy_name]
    elif policy_name not in CSP_NO_FALLBACK_DIRECTIVES and "default-src" in csp_dict:
        policy_values = csp_dict["default-src"]
    else:
        return -1

    # Keywords and schemes are matched case-insensitively
    policy_values = [value.lower() for value in policy_values]

    if policy_name == "script-src":
        return 0 if find_unsafe_script_directives(csp_dict) else 1

    # If the tested element is default-src, we must ensure that none of this unsafe values are present
    if policy_name == "default-src":
        policy_values = ignore_neutralized_values(policy_values)
        if any(value in CSP_CHECK_LISTS[policy_name] or is_broad_source(value) for value in policy_values):
            return 0
    # If the tested element is none of the previous list, we must ensure that one of this safe values is present
    else:
        # Keywords other than 'self' and 'none' ('unsafe-inline', a nonce, an empty
        # quoted string...) match no URL in these directives: browsers ignore them.
        effective_values = [
            value for value in policy_values if not value.startswith("'") or value in ("'self'", "'none'")
        ]
        # Browsers also ignore 'none' when other values are present: a source list
        # is a union, so "object-src 'none' https://example.com" allows example.com.
        if any(value != "'none'" for value in effective_values):
            effective_values = [value for value in effective_values if value != "'none'"]

        # A broad source allows far more than the safe value next to it:
        # "frame-ancestors 'self' *" lets any site frame the page.
        if any(
            is_broad_source(value) or (policy_name == "object-src" and value == "data:") for value in effective_values
        ):
            return 0
        return 1 if any(safe_value in effective_values for safe_value in CSP_CHECK_LISTS[policy_name]) else 0

    return 1


def check_policies_values(policy_name, policies) -> int:
    """Same as check_policy_values for a list of policies.

    Browsers enforce each policy on its own, so what one policy blocks stays blocked whatever the other ones allow,
    and a policy without the element doesn't weaken the others: the best result wins."""
    return max((check_policy_values(policy_name, csp_dict) for csp_dict in policies), default=-1)


def find_unknown_directives(csp_dict):
    """Return the list of directive names present in the CSP that are not part of the
    specification. Those are usually typos or misspelled directives, which are silently
    ignored by browsers and thus provide no protection at all."""
    return [name for name in csp_dict if name not in CSP_DIRECTIVES]


def has_strong_csp(response: Response, page: Html) -> bool:
    """Check if the response has a CSP header that may be difficult to bypass (not weak)"""
    csp_header = get_csp_header(response)
    readings = [split_csp_header(csp_header)] if csp_header else read_csp_meta(get_csp_meta(page))
    return check_policies_values("script-src", least_safe_reading("script-src", readings)) == 1
