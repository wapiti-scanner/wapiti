#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2008-2023 Nicolas Surribas
# Copyright (C) 2020-2024 Cyberwatch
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
from copy import deepcopy
from ipaddress import IPv6Address
from itertools import chain
import posixpath
from urllib.parse import urlparse as _urlparse, urlunparse, unquote, quote, quote_plus, urljoin, ParseResult
from typing import Optional, List, Tuple, Union, TYPE_CHECKING
import re

import httpx2
import idna

from wapitiCore.main.log import logging

if TYPE_CHECKING:
    from wapitiCore.net.response import Response

Parameters = Optional[Union[List[List[str]], str]]

# Characters left as is in the path and in the query of a request target. Anything else (space, control and
# non-ASCII characters, a few delimiters) is percent-encoded. These are the sets httpx2 applies to a URL.
_TARGET_PATH_SAFE = "".join(
    chr(i) for i in range(0x20, 0x7F) if i not in (0x20, 0x22, 0x23, 0x3C, 0x3E, 0x3F, 0x60, 0x7B, 0x7D)
)
_TARGET_QUERY_SAFE = "".join(chr(i) for i in range(0x20, 0x7F) if i not in (0x20, 0x22, 0x23, 0x3C, 0x3E))


def ascii_hostname(hostname: str) -> str:
    """Give the form of a hostname that is sent to the server: an internationalized name becomes its A-labels.

    A link may use either form (acad\u00e9mie.fr or xn--acadmie-hya.fr): with only one of them left, they are
    the same host for the scope and for the requests already seen.
    """
    if hostname.isascii():
        return hostname
    try:
        return idna.encode(hostname).decode("ascii")
    except idna.IDNAError:
        # Not a valid name: left as it is
        return hostname


def urlparse(url: str) -> ParseResult:
    """Parse a URL, with a hostname in lowercase and in its ASCII form."""
    url_parts = _urlparse(url)
    hostport = url_parts.netloc.rpartition("@")[2]
    bracketed = hostport.startswith("[")
    if ("[" in hostport or "]" in hostport) and not re.match(r"\[[^\[\]]*\](:|$)", hostport):
        # The standard library reads a host in the middle of a[b]c or [::1]a, depending on the version of Python
        raise ValueError("Invalid IPv6 URL")

    netloc = ""
    if url_parts.username is not None:
        netloc += url_parts.username
        if url_parts.password is not None:
            netloc += f":{url_parts.password}"
        netloc += "@"
    if url_parts.hostname is not None:
        # IP addresses in brackets (IPv6, or the [v1.x] form of RFC 3986) get them back
        netloc += f"[{url_parts.hostname}]" if bracketed else ascii_hostname(url_parts.hostname)
    try:
        port = url_parts.port
    except ValueError:
        # Malformed port (out of range or not a number) in a URL found on a target: keep it as
        # written, as the standard library does, so callers can still read the hostname.
        if bracketed:
            netloc += hostport.partition("]")[2]
        elif ":" in hostport:
            netloc += f":{hostport.partition(':')[2]}"
    else:
        if port is not None:
            netloc += f":{port}"
    return url_parts._replace(netloc=netloc)


def urlencode(query, safe='', quote_via=quote) -> str:
    """Encode a sequence of (name, value) pairs into a URL query string, in the order they are given.

    Unlike the standard library, a parameter whose value is None is encoded as a bare name."""
    pairs = []
    for name, value in query:
        name = quote_via(name if isinstance(name, bytes) else str(name), safe)
        if value is None:
            pairs.append(name)
        else:
            pairs.append(f"{name}={quote_via(value if isinstance(value, bytes) else str(value), safe)}")
    return "&".join(pairs)


# A name=value pair of a query string, or of a urlencoded body where ; is not a separator
_QUERY_PAIR = re.compile(r"[^&;]+")
_BODY_PAIR = re.compile(r"[^&]+")
_PAIR_PATTERNS = {"&;": _QUERY_PAIR, "&": _BODY_PAIR}


def parse_qsl(query_string: str, encoding: str = 'utf-8', errors: str = 'replace') -> List[Tuple[str, str]]:
    """Parse a percent-encoded query string into a list of (name, value) pairs.

    The pairs are split on '&' and ';', empty pairs are ignored and a name without an equal sign gets None
    as its value. encoding and errors specify how to decode the percent-encoded sequences."""
    result_list = []
    for pair in _QUERY_PAIR.findall(query_string):
        name, equal_sign, value = pair.partition('=')
        # Most names and values hold nothing to decode: it is only looked for, which is much faster
        if "%" in name or "+" in name:
            name = unquote(name.replace('+', ' '), encoding=encoding, errors=errors)
        if not equal_sign:
            value = None
        elif "%" in value or "+" in value:
            value = unquote(value.replace('+', ' '), encoding=encoding, errors=errors)

        result_list.append((name, value))
    return result_list


def _form_value_to_str(value) -> str:
    # Same conversion httpx2 applies to form values
    if value is True:
        return "true"
    if value is False:
        return "false"
    return str(value)


def encode_urlencoded_body(params) -> str:
    """Encode a list of [name, value] pairs as an application/x-www-form-urlencoded body.

    Same encoding as httpx2 (urlencode, a space becoming '+'), but unlike passing a dict to httpx2 the duplicate
    names (a=1&a=2) and the order of the parameters are kept, and a parameter without a value (None) is sent
    as a bare name like it was received, instead of name=.
    """
    pairs = []
    for name, value in params:
        if value is None:
            pairs.append(quote_plus(_form_value_to_str(name)))
        else:
            pairs.append(f"{quote_plus(_form_value_to_str(name))}={quote_plus(_form_value_to_str(value))}")
    return "&".join(pairs)


def parse_urlencoded_body(body: str) -> List[List[Optional[str]]]:
    """Decoded view of an application/x-www-form-urlencoded body, as a list of [name, value] pairs.

    The pairs are only split on '&' and a name without an equal sign gets None as its value.
    """
    params = []
    for pair in _BODY_PAIR.findall(body):
        name, equal_sign, value = pair.partition("=")
        if "%" in name or "+" in name:
            name = unquote(name.replace("+", " "), errors="replace")
        if not equal_sign:
            value = None
        elif "%" in value or "+" in value:
            value = unquote(value.replace("+", " "), errors="replace")

        params.append([name, value])
    return params


def _pair_spans(raw: str, separators: str) -> List[Tuple[int, int]]:
    """Positions (start, end) of the name=value pairs of a query string or of a urlencoded body.

    Empty pairs are skipped, so the spans come in the same order as the parameters of the decoded view."""
    pattern = _PAIR_PATTERNS.get(separators) or re.compile(f"[^{re.escape(separators)}]+")
    return [match.span() for match in pattern.finditer(raw)]


def encode_payload(value: str, encoding: str = "standard", plus: bool = False) -> str:
    """Encode a value put in a query string or, with plus, in a urlencoded body (a space is then a '+').

    encoding is standard (percent-encoded once), raw (left as it is) or double (percent-encoded twice)."""
    if encoding == "raw":
        return value
    if encoding == "double":
        return quote(quote(value, safe=""), safe="")
    if encoding != "standard":
        raise ValueError(f"Unknown payload encoding: {encoding}")
    return quote_plus(value) if plus else quote(value, safe="")


def _replace_pair_value(raw: str, separators: str, index: int, encoded_value: str) -> str:
    """Give a new value to the pair at the given index, every other byte of the string being left untouched."""
    start, end = _pair_spans(raw, separators)[index]
    name = raw[start:end].split("=", 1)[0]
    return f"{raw[:start]}{name}={encoded_value}{raw[end:]}"


_SCHEME_SLASHES = re.compile(r"(https?):(.*)", re.IGNORECASE | re.DOTALL)
_AUTHORITY_SEP = re.compile(r"[/?#]")
_BACKSLASHES_BEFORE_QUERY = re.compile(r"^[^?#]*")
_LEADING_SLASHES = re.compile(r"^/{2,}")
_ASCII_URL_JUNK = {0x09: None, 0x0A: None, 0x0D: None}


# pylint: disable=too-many-lines
def _fix_scheme_slashes(base: str, url: str, base_scheme: Optional[str] = None) -> Optional[str]:
    """Rewrite an http(s) URL the way a browser reads the slashes after the scheme.

    Browsers do not require the two slashes and ignore extra ones: https:other.url/x and
    https:///other.url/x both name the host other.url, as does the scheme-relative
    ///other.url/x. Written with the scheme of the base and fewer than two slashes, what
    follows is a relative reference instead: http:other.url/x on an http page is a path on
    the base host and http:/x an absolute path there. None when there is no host to read."""
    scheme_match = _SCHEME_SLASHES.match(url)
    result: Optional[str] = url
    if scheme_match:
        url_scheme, rest = scheme_match.group(1).lower(), scheme_match.group(2)
        if not rest.startswith("//") and url_scheme == (urlparse(base).scheme if base_scheme is None else base_scheme):
            if not rest:
                result = base.partition("#")[0]
            elif rest[0] not in "/?#":
                # The remainder is a relative reference, not a new absolute URL:
                # http:https://evil.com/x on an http page stays on the base host.
                # Prefixing "./" keeps urlparse from reading a scheme in it again.
                result = f"./{rest}"
            else:
                result = rest
        else:
            rest = rest.lstrip("/")
            result = f"{url_scheme}://{rest}" if _authority_has_host(rest) else None
    elif url.startswith("//"):
        rest = url.lstrip("/")
        result = f"//{rest}" if _authority_has_host(rest) else None
    return result


def _authority_has_host(rest: str) -> bool:
    """Whether what follows the slashes names a host, after any userinfo.

    The host is what follows the last "@" of the authority, so an empty user
    name (http://:pw@host/x) still names host, while https::80/x and
    https:user@/x name none."""
    authority = _AUTHORITY_SEP.split(rest, maxsplit=1)[0]
    host = authority.rpartition("@")[2]
    return bool(host) and host[0] not in "?#:" and not host[0].isspace()


def make_absolute(base: str, url: str, allow_fragments=True) -> str:
    """Convert a relative URL to an absolute one (with scheme, host, path, etc) and use the base href if present.

    @type base: str
    @param base: The base URL

    @type url: str
    @param url: A relative URL.

    @type allow_fragments: bool
    @param allow_fragments: Must be set to True if URLs with anchors must be kept
    @rtype: str
    """
    # Browsers ignore the spaces around an href or src value, and remove
    # every ASCII tab and newline from the URL (WHATWG URL parsing), so
    # "//<TAB>other.url/x" still names the host other.url
    url = url.strip().translate(_ASCII_URL_JUNK)
    if not url:
        return ""

    # Browsers treat a backslash as a slash before the query/fragment: \\other.url/x leaves the base host
    if "\\" in url:
        url = _BACKSLASHES_BEFORE_QUERY.sub(lambda match: match.group().replace("\\", "/"), url, count=1)

    current_url_parts = urlparse(base)
    scheme = current_url_parts.scheme
    domain = current_url_parts.netloc
    path = current_url_parts.path
    params = current_url_parts.params

    fixed_url = _fix_scheme_slashes(base, url, scheme)
    if fixed_url is None:
        return ""
    url = fixed_url

    try:
        parts = urlparse(url)
    except ValueError:
        # malformed URL, for example "Invalid IPv6 URL" errors due to square brackets
        return ""

    try:
        # urlparse tries to convert port in base10. an error is raised if port is not digits
        port = parts.port
        if parts.netloc.rpartition("@")[2].startswith("["):
            # Browsers only accept an IPv6 address in brackets, not the [v1.x] form of RFC 3986
            IPv6Address(parts.hostname)
    except ValueError:
        # A URL with a malformed port or address cannot be requested: drop it
        return ""

    if (
            (parts.scheme == "http" and port == 80) or
            (parts.scheme == "https" and port == 443)
    ):
        # Remove the port number if it is not necessary, be careful with IPv6 addresses:
        # don't use parts.hostname as it removes square brackets
        parts = parts._replace(netloc=parts.netloc.rsplit(":", 1)[0])

    query_string = parts.query
    url_path = parts.path or '/'
    url_path = posixpath.normpath(url_path.replace("\\", "/"))
    # Returns an empty string for everything that we don't want to deal with
    absolute_url = ""

    # https://stackoverflow.com/questions/7816818/why-doesnt-os-normpath-collapse-a-leading-double-slash
    if url_path.startswith("//"):
        url_path = _LEADING_SLASHES.sub("/", url_path)

    # normpath removes the trailing slash so we must add it if necessary
    if (parts.path.endswith(('/', '/.', '/..')) or parts.path in ('.', '..')) and not url_path.endswith('/'):
        url_path += '/'

    # a hack for auto-generated Apache directory index
    if query_string in [
            "C=D;O=A", "C=D;O=D", "C=M;O=A", "C=M;O=D",
            "C=N;O=A", "C=N;O=D", "C=S;O=A", "C=S;O=D"
    ]:
        query_string = ""

    if parts.scheme:
        if parts.scheme in ('http', 'https'):
            if parts.netloc and parts.netloc != "http:":  # malformed url
                absolute_url = urlunparse((parts.scheme, parts.netloc, url_path, parts.params, query_string, ''))
    elif url.startswith("//"):
        if parts.netloc:
            absolute_url = urlunparse((scheme, parts.netloc, url_path or '/', parts.params, query_string, ''))
    elif url.startswith("/"):
        absolute_url = urlunparse((scheme, domain, url_path, parts.params, query_string, ''))
    elif url.startswith("?"):
        absolute_url = urlunparse((scheme, domain, path, params, query_string, ''))
    elif url.startswith("#"):
        if allow_fragments:
            absolute_url = base + url
        else:
            absolute_url = base
    else:
        # relative path to file, subdirectory or parent directory
        current_directory = path if path.endswith("/") else path.rsplit("/", 1)[0] + "/"

        new_path = posixpath.normpath(current_directory + url_path)
        if url_path.endswith('/') and not new_path.endswith('/'):
            new_path += '/'

        absolute_url = urlunparse((scheme, domain, new_path, parts.params, query_string, ''))

    return absolute_url


_IMMUTABLE_TYPES = frozenset((str, bytes, int, float, bool, type(None)))


def _copy_value(value):
    if type(value) in _IMMUTABLE_TYPES:  # pylint: disable=unidiomatic-typecheck
        return value
    if type(value) is list:  # pylint: disable=unidiomatic-typecheck
        return [_copy_value(item) for item in value]
    return deepcopy(value)


def copy_params(params):
    """Copy a list of parameters ([[name, value], ...]) so that the copy can be changed freely.

    It gives what deepcopy() gives, much faster: deepcopy() spends most of its time finding out, for each
    string, that it has nothing to copy. A form of 2000 fields took 13 s to mutate because of it.
    Lists are copied at every level, strings and numbers are shared, anything else goes to deepcopy().
    One difference: a list present several times is copied each time, where deepcopy() gives one copy
    present several times. Parameters are then independent of each other, which is what is wanted here."""
    if type(params) is not list:  # pylint: disable=unidiomatic-typecheck
        return deepcopy(params)

    # The usual case, names and values of a query string or of a form: lists holding nothing to copy
    if set(map(type, params)) <= {list} and _IMMUTABLE_TYPES.issuperset(map(type, chain.from_iterable(params))):
        return [param[:] for param in params]

    return [_copy_value(param) for param in params]


def _with_value(params: list, index: int, value) -> list:
    """Give the list of parameters with a new value for one of them, the given list being left as it is."""
    params = list(params)
    param = list(params[index])
    param[1] = value
    params[index] = param
    return params


class Request:
    # pylint: disable=too-many-positional-arguments
    def __init__(
            self,
            path: str,
            method: str = "",
            get_params: Parameters = None,
            post_params: Parameters = None,
            file_params: list = None,
            headers: Union[httpx2.Headers, dict, list] = None,
            encoding: str = "UTF-8",
            enctype: str = "",
            referer: str = "",
            link_depth: int = 0
    ):
        """Create a new Request object.

        Takes the following arguments:
            path : The path of the HTTP resource on the server. It can contain a query string: that query string
                                      is the wire form, it is sent as is (get_params then gives its decoded view).
            get_params : A list of key/value parameters (each one is a list of two string), decoded.
                                      They are encoded when the request is sent. If given, the query string of
                                      path is ignored.
            post_params : Same structure as above but specify the parameters sent in the HTTP body.
                                      It can also be a string: that string is the wire form of the body, it is sent
                                      as is (for an urlencoded body, post_params then gives its decoded view).
                                      Bytes are a wire form too, for a body that is not valid UTF-8: they are
                                      sent as is, the string views replacing what can't be decoded.
            file_params : Same as above expect the values are a tuple (filename, file_content).
            encoding : A string specifying the encoding used to send data to this URL.
                                  Don't mistake it with the encoding of the webpage pointed out by the Request.
            referer : The URL from which the current Request was found.
        """
        url_parts = urlparse(path)
        # Raises ValueError on a malformed port: such a URL cannot be requested
        port = url_parts.port

        if (
                (url_parts.scheme == "http" and port == 80) or
                (url_parts.scheme == "https" and port == 443)
        ):
            # Remove the port number if it is not necessary
            url_parts = url_parts._replace(netloc=url_parts.netloc.rsplit(":", 1)[0])

        self._resource_path = urlunparse((url_parts.scheme, url_parts.netloc, url_parts.path, url_parts.params, '', ''))
        self._fragment = url_parts.fragment or ""
        # Path as it must appear on the request line: dot segments and such are kept
        # (built by hand: without a host, urlunparse may drop leading slashes depending on the Python version)
        self._target_path = url_parts.path + (f";{url_parts.params}" if url_parts.params else "") or "/"

        # Most of the members of a Request object are immutable so we compute
        # the data only one time (when asked for) and we keep it in memory for less
        # calculations in those "cached" vars.
        self._cached_url = ""
        self._cached_get_keys = None
        self._cached_post_keys = None
        self._cached_file_keys = None
        self._cached_hash = None

        self._cached_hash_params = None

        if not method:
            # For lazy
            if post_params or file_params:
                self._method = "POST"
            else:
                self._method = "GET"
        else:
            self._method = method

        self._enctype = ""
        if self._method in ["POST", "PUT", "PATCH"]:
            if enctype:
                # Only the media type is case-insensitive: the case of the parameters is kept, it matters
                # for a multipart boundary or for the action of a SOAP 1.2 request
                media_type, separator, parameters = enctype.strip().partition(";")
                self._enctype = media_type.lower() + separator + parameters
            else:
                if file_params:
                    self._enctype = "multipart/form-data"
                else:
                    self._enctype = "application/x-www-form-urlencoded"

        # same structure as _get_params, see below
        # Urlencoded body received as such (wire form): sent as is, the parameters being its decoded view
        self._raw_body = None
        # Body received as bytes that are not valid UTF-8: what is sent, the string being only a view of it
        self._body_bytes = None
        if isinstance(post_params, bytes):
            try:
                post_params = post_params.decode("utf-8")
            except UnicodeDecodeError:
                if not self.is_multipart:
                    self._body_bytes = post_params
                post_params = post_params.decode("utf-8", "replace")

        if not post_params:
            # None or empty string or empty list
            self._post_params = []
        else:
            if isinstance(post_params, list):
                # Non-empty list
                self._post_params = copy_params(post_params)
            elif isinstance(post_params, str):
                if "urlencoded" in self.enctype:
                    self._raw_body = post_params
                    self._post_params = parse_urlencoded_body(post_params)
                elif self.is_multipart:
                    # special case of multipart is dealt when sending request
                    self._post_params = []
                    for post_param in post_params.split("&"):
                        if post_param.find("=") > 0:
                            self._post_params.append(post_param.split("=", 1))
                        else:
                            # ?param without value
                            self._post_params.append([post_param, None])
                else:
                    # must be something like application/json or text/xml
                    self._post_params = post_params

        # eg: files = [['file_field', ('file_name', 'file_content')]]
        if not file_params:
            self._file_params = []
        else:
            # Whatever was given (a tuple of files...) the request gets its own copy
            self._file_params = copy_params(file_params)

        # eg: get = [['id', '25'], ['color', 'green']]
        # Query string received as such (wire form): sent as is, the parameters being its decoded view
        self._raw_query = None
        if not get_params:
            self._get_params = []
            if url_parts.query:
                self._raw_query = url_parts.query
                self._get_params = [[k, v] for k, v in parse_qsl(url_parts.query)]
        else:
            self._get_params = copy_params(get_params)

        self._encoding = encoding
        self._referer = referer
        self._link_depth = link_depth
        self._file_path = url_parts.path
        self._hostname = url_parts.hostname
        self._scheme = url_parts.scheme or ""
        self._netloc = url_parts.netloc

        self._port = 80
        if port is not None:
            self._port = port
        elif url_parts.scheme == "https":
            self._port = 443
        self._headers = httpx2.Headers(headers or {})
        self.sent_headers: Optional[httpx2.Headers] = None
        self._response_content = None
        self._size = 0
        self._path_id = None

    def __hash__(self):
        if self._cached_hash is None:
            self._cached_hash = self.hash_with_params(self._get_params, self._post_params, self._file_params)
        return self._cached_hash

    def hash_with_params(self, get_params, post_params, file_params) -> int:
        """Give the hash this request would have with these parameters, without building that request.

        The mutators need it for each parameter of a request, to skip the ones already attacked."""
        get_kv = tuple(map(tuple, get_params))
        if isinstance(post_params, list):
            post_kv = tuple(map(tuple, post_params))
        else:
            post_kv = (self._enctype, post_params)
        file_kv = tuple((param[0], param[1][0]) for param in file_params)

        return hash((self._method, self._resource_path, get_kv, post_kv, file_kv))

    def __eq__(self, other):
        if not isinstance(other, Request):
            return NotImplemented

        if self._method != other.method:
            return False

        if self._resource_path != other.path:
            return False

        if self._fragment != other.fragment:
            return False

        return hash(self) == hash(other)

    def __lt__(self, other):
        if not isinstance(other, Request):
            return NotImplemented
        if self.url < other.url:
            return True

        if self.url == other.url:
            return self.encoded_data < other.encoded_data
        return False

    def __le__(self, other):
        if not isinstance(other, Request):
            return NotImplemented
        if self.url < other.url:
            return True
        if self.url == other.url:
            return self.encoded_data <= other.encoded_data
        return False

    def __ne__(self, other):
        if not isinstance(other, Request):
            return NotImplemented

        return not self == other

    def __gt__(self, other):
        if not isinstance(other, Request):
            return NotImplemented
        if self.url > other.url:
            return True
        if self.url == other.url:
            return self.encoded_data > other.encoded_data
        return False

    def __ge__(self, other):
        if not isinstance(other, Request):
            return NotImplemented
        if self.url > other.url:
            return True
        if self.url == other.url:
            return self.encoded_data >= other.encoded_data
        return False

    @property
    def parameters_count(self) -> int:
        if isinstance(self._post_params, list):
            return len(self.get_params) + len(self._post_params) + len(self._file_params)

        return len(self.get_params) + len(self._file_params)

    @staticmethod
    def _encoded_keys(params) -> str:
        return "&".join([quote(key, safe='%') for key in sorted(kv[0] for kv in params)])

    def __repr__(self):
        if self._get_params:
            buff = f"{self._method} {self.url} ({self._link_depth})"
        else:
            buff = f"{self._method} {self._resource_path} ({self._link_depth})"

        if self._post_params:
            buff += "\n\tdata: " + self.encoded_data.replace("\n", "\n\t")
        if self._file_params:
            buff += "\n\tfiles: " + self.encoded_files

        return buff

    @property
    def headers(self) -> httpx2.Headers:
        return self._headers

    def add_header(self, key: str, value: str):
        """Adds or updates a header."""
        self._headers[key] = value

    def update_headers(self, new_headers: Union[dict, list]):
        """Updates headers from a dictionary or a list of tuples."""
        self._headers.update(new_headers)

    def set_sent_headers(self, headers: httpx2.Headers):
        """Set the sent HTTP headers while requesting the resource"""
        self.sent_headers = headers

    @property
    def response_content(self) -> str:
        return self._response_content

    def set_response_content(self, content: str):
        self._response_content = content

    @property
    def size(self) -> int:
        return self._size

    @size.setter
    def size(self, value: int):
        self._size = value

    @property
    def url(self) -> str:
        if not self._cached_url:
            if self.query:
                self._cached_url = f"{self._resource_path}?{self.query}"
            else:
                self._cached_url = self._resource_path
        return self._cached_url

    @property
    def target(self) -> bytes:
        """Request target (path and query) to put on the request line, byte for byte.

        The HTTP library would rewrite the URL (dot segments removed, parameters encoded its own way): the
        crawler sends this value instead, so what goes on the wire is what this object describes.
        """
        path = self._target_path if self._target_path.startswith("/") else f"/{self._target_path}"
        target = quote(path, safe=_TARGET_PATH_SAFE)
        if self.query:
            target += f"?{self.query}"
        return target.encode("ascii")

    @property
    def query(self) -> str:
        """Query string as it is sent, without the question mark.

        A query string received as such (URL given to the constructor) is kept byte for byte, only the characters
        that can't appear on a request line are percent-encoded. Otherwise it is the encoding of the parameters.
        """
        if self._raw_query is not None:
            return quote(self._raw_query, safe=_TARGET_QUERY_SAFE)
        return quote(self._encode_params(self._get_params), safe=_TARGET_QUERY_SAFE)

    @property
    def body(self) -> Optional[str]:
        """Body as it is sent, None for a multipart request whose body is built by the HTTP library.

        A body received as such (string given to the constructor) is kept as is. Otherwise it is the urlencoded
        form of the parameters.
        """
        if self.is_multipart:
            return None
        if self._raw_body is not None:
            return self._raw_body
        if isinstance(self._post_params, str):
            return self._post_params
        return encode_urlencoded_body(self._post_params)

    @property
    def body_bytes(self) -> Optional[bytes]:
        """Bytes of the body as they are sent, None for a multipart request."""
        if self.is_multipart:
            return None
        if self._body_bytes is not None:
            return self._body_bytes
        return self.body.encode("utf-8", "surrogatepass")

    def _sibling(self, query: Optional[str], get_params, post_params, file_params) -> "Request":
        url = self._resource_path
        if query is not None:
            url += f"?{quote(query, safe=_TARGET_QUERY_SAFE)}"

        return Request(
            url,
            method=self._method,
            get_params=get_params,
            post_params=post_params,
            file_params=file_params,
            referer=self._referer,
            link_depth=self._link_depth,
            enctype=self._enctype,
        )

    def with_param(self, situation: str, index: int, value, encoding: str = "standard") -> "Request":
        """Return a copy of the request (without its headers) where a parameter received a new value.

        situation is GET (query string), POST (urlencoded body or multipart field) or FILE, index is the position
        of the parameter in get_params, post_params or file_params.
        When the query string or the body were given as such, only the bytes of that value change: the other
        parameters are sent like in the original request.
        encoding tells how the value is encoded in a query string or in a urlencoded body, see encode_payload.
        Anywhere else (multipart field, file) the value is sent as it is.
        """
        query = self._raw_query
        get_params = None
        if situation == "GET" and query is None and encoding != "standard":
            # Such a value can't be given through a list of parameters: go through the wire form
            query = self._encode_params(self._get_params)

        # The lists given to the new request are copied by it: only the one that changes is copied here,
        # and only its first level
        if query is None:
            get_params = self._get_params
            if situation == "GET":
                get_params = _with_value(get_params, index, value)
        elif situation == "GET":
            query = _replace_pair_value(query, "&;", index, encode_payload(value, encoding))

        post_params = self._raw_body
        if situation == "POST" and post_params is None and encoding != "standard" and "urlencoded" in self._enctype:
            post_params = encode_urlencoded_body(self._post_params)

        if post_params is None:
            post_params = self._post_params
            if situation == "POST":
                post_params = _with_value(post_params, index, value)
        elif situation == "POST":
            post_params = _replace_pair_value(post_params, "&", index, encode_payload(value, encoding, plus=True))

        if self._body_bytes is not None:
            # Work on a lossless view so the bytes of the other parameters stay as they are
            lossless = self._body_bytes.decode("utf-8", "surrogateescape")
            if situation == "POST":
                lossless = _replace_pair_value(lossless, "&", index, encode_payload(value, encoding, plus=True))
            post_params = lossless.encode("utf-8", "surrogateescape")

        file_params = self._file_params
        if situation == "FILE":
            file_params = _with_value(file_params, index, value)

        return self._sibling(query, get_params, post_params, file_params)

    def with_body(self, body: str) -> "Request":
        """Return a copy of the request (without its headers) with another raw body (JSON, XML...)."""
        get_params = self.get_params if self._raw_query is None else None
        return self._sibling(self._raw_query, get_params, body, self.file_params)

    @property
    def fragment(self) -> str:
        return self._fragment

    @property
    def url_with_fragment(self) -> str:
        if self._fragment:
            return f"{self.url}#{self._fragment}"
        return self.url

    @property
    def hostname(self) -> str:
        return self._hostname

    @property
    def netloc(self) -> str:
        return self._netloc

    @property
    def scheme(self) -> str:
        return self._scheme.lower()

    @property
    def port(self) -> int:
        return self._port

    @property
    def path(self) -> str:
        return self._resource_path

    @property
    def file_path(self) -> str:
        return self._file_path

    @property
    def is_root(self) -> bool:
        return self._file_path == "/"

    @property
    def root(self) -> str:
        return urljoin(self.path, "/")

    @property
    def file_ext(self) -> str:
        return posixpath.splitext(self._file_path)[1].lower()

    @property
    def file_name(self) -> str:
        return posixpath.basename(self._file_path)

    @property
    def dir_name(self) -> str:
        if self.file_name:
            return posixpath.dirname(self._resource_path) + "/"
        return self._resource_path

    @property
    def is_directory(self) -> bool:
        return self.path.endswith("/")

    @property
    def parent_dir(self) -> str:
        if self.file_name:
            return posixpath.dirname(self._resource_path) + "/"
        if self.is_root:
            return self._resource_path
        return posixpath.dirname(posixpath.dirname(self._resource_path)) + "/"

    @property
    def method(self) -> str:
        return self._method

    @property
    def encoding(self) -> str:
        return self._encoding

    @property
    def enctype(self) -> str:
        return self._enctype

    @property
    def is_multipart(self) -> bool:
        return "multipart" in self._enctype

    @property
    def media_type(self) -> str:
        """Content type of the body without its parameters, in lower case."""
        return self._enctype.split(";")[0].strip()

    @property
    def is_json(self) -> bool:
        # The content type may carry parameters: application/json; charset=utf-8
        return self.media_type == "application/json"

    @property
    def is_xml(self) -> bool:
        # text/xml, application/xml and the types built on XML such as application/soap+xml
        return self.media_type in ("text/xml", "application/xml") or self.media_type.endswith("+xml")

    @property
    def referer(self) -> str:
        return self._referer

    @property
    def link_depth(self) -> int:
        return self._link_depth

    @link_depth.setter
    def link_depth(self, value: int):
        self._link_depth = value

    # To prevent errors, always return a copy of the internal lists
    @property
    def get_params(self):
        # Return a list of lists containing two elements (parameter name and parameter value)
        return copy_params(self._get_params)

    @property
    def post_params(self):
        if isinstance(self._post_params, list):
            return copy_params(self._post_params)
        return self._post_params

    @property
    def file_params(self):
        return copy_params(self._file_params)

    # Read-only access to internal params without deepcopy overhead.
    # WARNING: callers MUST NOT modify the returned data structures.
    @property
    def get_params_ref(self):
        """Return get params without copying. Do NOT modify the returned data."""
        return self._get_params

    @property
    def post_params_ref(self):
        """Return post params without copying. Do NOT modify the returned data."""
        return self._post_params

    @property
    def file_params_ref(self):
        """Return file params without copying. Do NOT modify the returned data."""
        return self._file_params

    @property
    def get_keys(self):
        if self._get_params:
            return list(zip(*self._get_params))[0]
        return ()

    @property
    def post_keys(self):
        if isinstance(self._post_params, list) and self._post_params:
            return list(zip(*self._post_params))[0]
        return ()

    @property
    def file_keys(self):
        if self._file_params:
            return list(zip(*self._file_params))[0]
        return ()

    @staticmethod
    def _encode_params(params) -> str:
        if not params:
            return ""

        if not isinstance(params, list):
            return params

        key_values = []
        for param_key, param_value in params:
            if isinstance(param_value, (tuple, list)):
                key_values.append((param_key, param_value[0]))
            else:
                # May be empty string or None but will be processed differently by our own urlencode()
                key_values.append((param_key, param_value))

        return urlencode(key_values)

    @property
    def encoded_params(self) -> str:
        return self.query

    @property
    def encoded_data(self) -> str:
        """Return the body of the request as it is sent (for multipart: the urlencoded form of its fields)"""
        if self.is_multipart:
            return self._encode_params(self._post_params)
        return self.body

    @property
    def encoded_files(self) -> str:
        return self._encode_params(self._file_params)

    @property
    def encoded_get_keys(self) -> str:
        if self._cached_get_keys is None:
            self._cached_get_keys = self._encoded_keys(self._get_params)
        return self._cached_get_keys

    @property
    def encoded_post_keys(self):
        if self._cached_post_keys is None and "urlencoded" in self.enctype:
            self._cached_post_keys = self._encoded_keys(self._post_params)
        return self._cached_post_keys

    @property
    def encoded_file_keys(self) -> str:
        if self._cached_file_keys is None:
            self._cached_file_keys = self._encoded_keys(self._file_params)
        return self._cached_file_keys

    @property
    def encoded_keys(self) -> str:
        return f"{self.encoded_get_keys}|{self.encoded_post_keys}|{self.encoded_file_keys}"

    @property
    def pattern(self) -> str:
        return f"{self.path}?{self.encoded_keys}"

    @property
    def hash_params(self):
        if self._cached_hash_params is None:
            self._cached_hash_params = hash(self.pattern)
        return self._cached_hash_params

    @property
    def path_id(self) -> int:
        return self._path_id

    @path_id.setter
    def path_id(self, value: int):
        self._path_id = value


def is_valid_url(url: str):
    """Verify if the url provided has the right format"""
    try:
        parts = urlparse(url)
        _ = parts.port
    except ValueError:
        logging.error("Invalid port number given in URL %s", url)
        return False

    if parts.scheme in ("http", "https") and parts.netloc:
        return True

    logging.error("Error: %s is not a valid URL", url)
    return False
