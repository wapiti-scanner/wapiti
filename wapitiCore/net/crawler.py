#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2006-2023 Nicolas SURRIBAS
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

# Standard libraries
from urllib.parse import urlunparse
import warnings
import functools
from typing import Callable, Generator, Optional, TYPE_CHECKING, Union
import asyncio
import ssl

# Third-parties
import httpx
# https://github.com/ulodciv/httpx-ntlm
from httpx_ntlm import HttpNtlmAuth

# Internal libraries
from wapitiCore.net import web
from wapitiCore.net.body import read_body
from wapitiCore.net.classes import CrawlerConfiguration, MAX_PAGE_SIZE
from wapitiCore.net.web import ascii_hostname, urlparse

from wapitiCore.net.response import Response
from wapitiCore.main.log import logging, log_orange

if TYPE_CHECKING:
    from wapitiCore.net.scope import Scope

warnings.filterwarnings(action='ignore', category=UserWarning, module='bs4')

DEFAULT_PORTS = {"http": 80, "https": 443}


def retry(delay=1, times=3):
    """
    A decorator for retrying a request with a specified delay in case of Timeout exception

    Parameter List
    -------------
    :param delay: Amount of delay (seconds) needed between successive retries.
    :param times: no of times the function should be retried
    """

    def outer_wrapper(function):
        @functools.wraps(function)
        async def inner_wrapper(*args, **kwargs):
            final_excep = None
            for counter in range(times):
                if counter > 0:
                    await asyncio.sleep(delay)

                try:
                    value = await function(*args, **kwargs)
                    return value
                except httpx.NetworkError as exception:
                    raise exception
                except httpx.TimeoutException as exception:
                    final_excep = exception

            if final_excep is not None:
                raise final_excep

        return inner_wrapper

    return outer_wrapper


async def drop_cookies_from_request(request):
    """Removes the Cookie header from the request."""
    # Would have been better to remove the cookie from the response but it doesn't seem to work.
    # Result should be the same though.
    try:
        del request.headers["cookie"]
    except KeyError:
        pass


def header_bytes(text: str) -> bytes:
    """Bytes of a header given on the command line. httpx only accepts ASCII text, but sends bytes as they are.

    surrogateescape: Python decodes the arguments with it, so bytes which are not UTF-8 are sent as they were typed.
    """
    return text.encode("utf-8", "surrogateescape")


def raw_header(headers: httpx.Headers, name: str) -> Optional[bytes]:
    """Value of a header, not decoded: the text given by httpx depends on the other headers."""
    values = [value for key, value in headers.raw if key.lower() == name.lower().encode()]
    return b", ".join(values) if values else None


def set_raw_header(headers: httpx.Headers, name: str, value: bytes):
    """Set a header to the given bytes, at the same place if it was there.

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
        result.append((name, value))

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


# Headers to send to a given host (AsyncCrawler.headers_for_host): those of the operator only go to the scope
HeadersForHost = Callable[[str], httpx.Headers]


def secrets_receiver_check(configuration: CrawlerConfiguration) -> Callable[[str], bool]:
    """Return a function telling whether a host may receive the secrets given for the target.

    These secrets are the headers given by the operator (-H, --jwt) and the HTTP credentials. A host gets them
    when it is in the scan scope (Scope.check_host: the target host, its domain with --scope domain, any host with
    --scope punk), or without scope when it is the host of the base request.
    """
    scope = configuration.scope
    if scope is not None:
        return scope.check_host

    base_host = (configuration.base_request.hostname or "").lower()
    return lambda hostname: ascii_hostname(hostname.lower()) == base_host


class ScopedAuth(httpx.Auth):
    """HTTP authentication applied only to the hosts allowed to receive the credentials of the target.

    A redirect followed out of the target, or a URL given by the operator outside the scope (--swagger),
    is sent without credentials.
    """

    def __init__(self, auth: httpx.Auth, is_allowed: Callable[[str], bool]):
        self._auth = auth
        self._is_allowed = is_allowed
        # Digest and NTLM read the 401 response to compute their answer
        self.requires_request_body = auth.requires_request_body
        self.requires_response_body = auth.requires_response_body

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        if self._is_allowed(request.url.host):
            yield from self._auth.auth_flow(request)
        else:
            yield request


class OperatorHeadersGuard:
    """Request hook keeping the headers given by the operator (-H, --jwt, --cookie-value...) for the scope.

    httpx calls it right before sending each request, every hop of a redirect included. The host of the request
    decides: _restore on a host allowed by is_allowed (see secrets_receiver_check), _withhold elsewhere.

    The hook can't tell where a header comes from, so it compares values:
    - The operator headers are headers of the httpx client: async_send copies them into every request and lets
      the headers given by a module for this request override them.
    - httpx builds the request of a redirect from the headers of the previous request: a request to the target
      that follows a hop through another host carries what the hook left on that hop.

    _withhold, on a host that may not receive the secrets:
    - only a header still holding the operator's value is touched: a value given by a module is kept;
    - a header that the crawler sends anyway (User-Agent, Accept...) gets its default value back instead of
      being removed;
    - Cookie: httpx only fills the Cookie header from the jar when the request has none, so the operator's
      header took the place of the cookies that the jar holds for this host. They are put back once it is
      removed (an identity provider keeps its session during a login).

    _restore, on an allowed host, puts back the headers lost on the way, as in target -> identity provider ->
    target: a header that is missing or holds its default value gets the operator's value. The operator's Cookie
    header replaces the cookies of the jar, as it always did on the target.
    """

    def __init__(self, operator_headers: dict, default_headers: dict, is_allowed: Callable[[str], bool]):
        # Lowercase name -> (name as given, value): the case of the names is kept on the wire.
        # The values are compared as bytes: a difference of decoding would send the secrets to another host.
        self._operator = {name.lower(): (name, header_bytes(value)) for name, value in operator_headers.items()}
        self._defaults = {name.lower(): (name, header_bytes(value)) for name, value in default_headers.items()}
        self.is_allowed = is_allowed
        # Cookie jar of the client, set once the client exists
        self.cookies: Optional[httpx.Cookies] = None

    def public_headers(self, headers: httpx.Headers) -> httpx.Headers:
        """Return a copy of the given headers without those given by the operator."""
        headers = httpx.Headers(headers)
        for lower_name in self._operator:
            if lower_name in self._defaults:
                set_raw_header(headers, *self._defaults[lower_name])
            else:
                headers.pop(lower_name, None)
        return headers

    async def __call__(self, request: httpx.Request):
        if self.is_allowed(request.url.host):
            self._restore(request)
        else:
            self._withhold(request)

    def _restore(self, request: httpx.Request):
        for lower_name, (name, value) in self._operator.items():
            current = raw_header(request.headers, lower_name)
            if lower_name == "cookie":
                # As always, the operator's Cookie header replaces the cookies of the jar on the target
                if current != value:
                    set_raw_header(request.headers, name, value)
            elif current is None or (lower_name in self._defaults and current == self._defaults[lower_name][1]):
                set_raw_header(request.headers, name, value)

    def _withhold(self, request: httpx.Request):
        for lower_name, (_, value) in self._operator.items():
            if raw_header(request.headers, lower_name) != value:
                continue

            if lower_name == "cookie":
                # The header took the place of the cookies that the jar holds for this host
                del request.headers[lower_name]
                if self.cookies is not None:
                    self.cookies.set_cookie_header(request)
            elif lower_name in self._defaults:
                set_raw_header(request.headers, *self._defaults[lower_name])
            else:
                del request.headers[lower_name]


def _group_multipart_fields(params) -> dict:
    """Group [name, value] pairs by name for httpx multipart encoding, so duplicate names are all sent."""
    fields = {}
    for name, value in params:
        fields.setdefault(name, []).append(value)
    return fields


class AsyncCrawler:
    SUCCESS = 0
    TIMEOUT = 1
    HTTP_ERROR = 2
    INVALID_URL = 3
    CONNECT_ERROR = 4
    SSL_ERROR = 5
    UNKNOWN_ERROR = 6

    def __init__(
            self,
            base_request: web.Request,
            client: httpx.AsyncClient,
            timeout: float = 10.0,
            scope: Optional["Scope"] = None,
            max_page_size: int = MAX_PAGE_SIZE,
    ):
        self._base_request = base_request
        self._client = client
        self._scope = scope
        # Bytes kept from a response body once decompressed (the rest is not read), 0 for no limit
        self.max_page_size = max_page_size
        # Hosts we already warned about when refusing to follow a redirect, to keep the log readable
        self._refused_redirect_hosts = set()
        # Apply the configured timeout to every phase, including read. A None read
        # timeout lets a stalled/slow-trickling server block `response.read()`
        # forever (the whole scan hangs unless --max-scan-time / --max-attack-time
        # is set). httpx's read timeout is per-chunk, so a large but progressing
        # download is unaffected; only a genuine stall (no data for `timeout`s)
        # is interrupted. This also matches the per-call timeout paths below,
        # which already build httpx.Timeout(timeout) with every phase set.
        self._timeout = httpx.Timeout(timeout)

        self.is_logged_in = False
        # Set by with_configuration when the operator gave headers
        self.headers_guard: Optional[OperatorHeadersGuard] = None
        self.auth_url: str = self._base_request.url

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
        return False

    @classmethod
    def with_configuration(cls, configuration: CrawlerConfiguration) -> "AsyncCrawler":
        headers = {
            "User-Agent": configuration.user_agent,
            "Accept-Language": "en-US",
            "Accept-Encoding": "gzip, deflate, br",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8"
        }

        if not configuration.compression:
            headers["Accept-Encoding"] = "identity"

        default_headers = dict(headers)
        for name, value in (configuration.headers or {}).items():
            # The case does not matter: "user-agent" replaces "User-Agent". Sending both would
            # also hide the operator's value from OperatorHeadersGuard.
            headers = {
                current_name: current_value for current_name, current_value in headers.items()
                if current_name == name or current_name.lower() != name.lower()
            }
            headers[name] = value

        if not configuration.compression:
            headers = {name: value for name, value in headers.items() if name.lower() != "accept-encoding"}
            headers["Accept-Encoding"] = "identity"

        # Don't send cookies manually, the client will do it for us
        if "cookie" in headers:
            del headers["cookie"]

        ssl_context = httpx.create_ssl_context()
        ssl_context.check_hostname = configuration.secure
        ssl_context.verify_mode = ssl.CERT_REQUIRED if configuration.secure else ssl.CERT_NONE

        # Allows dead protocols like SSL and TLS1
        ssl_context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

        auth = None
        if configuration.http_credential:
            if configuration.http_credential.method == "basic":
                auth = httpx.BasicAuth(
                    configuration.http_credential.username,
                    configuration.http_credential.password
                )
            elif configuration.http_credential.method == "digest":
                auth = httpx.DigestAuth(
                    configuration.http_credential.username,
                    configuration.http_credential.password
                )
            elif configuration.http_credential.method == "ntlm":
                auth = HttpNtlmAuth(
                    configuration.http_credential.username,  # username should be in the form "domain\user"
                    configuration.http_credential.password
                )

        may_receive_secrets = secrets_receiver_check(configuration)
        if auth is not None:
            auth = ScopedAuth(auth, may_receive_secrets)

        request_hooks = []
        headers_guard = None
        if configuration.headers:
            headers_guard = OperatorHeadersGuard(configuration.headers, default_headers, may_receive_secrets)
            request_hooks.append(headers_guard)
        if configuration.drop_cookies:
            request_hooks.append(drop_cookies_from_request)

        client = httpx.AsyncClient(
            auth=auth,
            headers={header_bytes(name): header_bytes(value) for name, value in headers.items()},
            cookies=configuration.cookies,
            verify=ssl_context,
            proxy=cls._fix_proxy_url(configuration.proxy),
            timeout=configuration.timeout,
            event_hooks={"request": request_hooks} if request_hooks else None,
        )

        # httpx remembers the encoding of its own headers (ASCII) and couldn't read ours: let it detect it again
        client.headers.encoding = None
        client.max_redirects = 5
        crawler = cls(
            configuration.base_request,
            client,
            configuration.timeout,
            scope=configuration.scope,
            max_page_size=configuration.max_page_size,
        )
        if headers_guard is not None:
            headers_guard.cookies = client.cookies
            crawler.headers_guard = headers_guard
        return crawler

    @staticmethod
    def _fix_proxy_url(proxy: str) -> Optional[str]:
        """Set a proxy to use for HTTP requests."""
        if not proxy:
            return None

        url_parts = urlparse(proxy)
        protocol = url_parts.scheme.lower()

        if protocol not in ("http", "https", "socks", "socks5"):
            raise ValueError(f"Unknown proxy type: {protocol}")

        if protocol == "socks":
            protocol = "socks5"

        return urlunparse((protocol, url_parts.netloc, '/', '', '', ''))

    @property
    def timeout(self):
        return self._timeout

    @staticmethod
    def _effective_port(url: httpx.URL) -> Optional[int]:
        return url.port or DEFAULT_PORTS.get(url.scheme)

    def is_redirect_allowed(self, origin: httpx.URL, destination: httpx.URL) -> bool:
        """Tell whether a redirect from origin may be followed to destination.

        The target decides where it redirects, so following blindly would let it drive the scanner to hosts
        the operator never meant to reach (internal services, cloud metadata, a third party receiving the
        custom headers...). A redirect is followed when it stays on the host and port of the original request,
        upgrades it to HTTPS on the same host (very common) or lands within the scan scope.
        """
        if destination.host == origin.host:
            if destination.scheme == "https" or self._effective_port(destination) == self._effective_port(origin):
                return True

        return self._scope is not None and self._scope.check(str(destination))

    @staticmethod
    def _set_target(httpx_request: httpx.Request, request: web.Request):
        """Make httpx write the request target computed by the Request object instead of its own rewrite of the URL.

        httpx removes the dot segments of the path (/a/../b is sent as /b), which defeats path traversal
        payloads, and offers no public way to opt out. The path and query are set on the URL it already parsed:
        everything derived from the URL (request line, absolute form for a proxy, digest authentication,
        resolution of a relative redirect) then agrees with what is sent.
        """
        path, has_query, query = request.target.decode("ascii").partition("?")
        url = httpx_request.url
        # pylint: disable=protected-access
        url._uri_reference = url._uri_reference._replace(path=path, query=query if has_query else None)

    async def _send(
            self,
            request: httpx.Request,
            stream: bool,
            follow_redirects: bool,
            allow_offsite_redirects: bool,
            max_size: int,
    ) -> httpx.Response:
        """Send the request, following redirects ourselves so each hop goes through is_redirect_allowed.

        With allow_offsite_redirects the check is skipped: this is for URLs the operator gave explicitly
        or resources that are not the target at all (CVE data downloads...). When a hop is refused the
        redirect response itself is returned, like a scan with follow_redirects=False would get.

        Every response is obtained in stream mode so its body is read by read_body, which keeps at most
        max_size bytes of it. With stream the body of the final response is left to the caller.
        """
        history = []
        response = await self._client.send(request, stream=True, follow_redirects=False)

        while follow_redirects and response.next_request is not None:
            next_request = response.next_request

            if not allow_offsite_redirects and not self.is_redirect_allowed(request.url, next_request.url):
                if next_request.url.host not in self._refused_redirect_hosts:
                    self._refused_redirect_hosts.add(next_request.url.host)
                    # log_orange formats with str.format, not with %
                    log_orange(
                        "[!] Not following the redirect from {} to {}: outside of the target and the scan scope",
                        request.url,
                        next_request.url
                    )
                else:
                    logging.debug("Not following the redirect from %s to %s", request.url, next_request.url)
                break

            if len(history) >= self._client.max_redirects:
                # The response was obtained in stream mode: its connection is held until it is closed
                await response.aclose()
                raise httpx.TooManyRedirects("Exceeded maximum allowed redirects.", request=next_request)

            await read_body(response, max_size)
            history.append(response)
            response = await self._client.send(next_request, stream=True, follow_redirects=False)

        if not stream:
            await read_body(response, max_size)

        response.history = history
        return response

    @property
    def user_agent(self):
        """Getter for user-agent property"""
        return self._client.headers["User-Agent"]

    @user_agent.setter
    def user_agent(self, value: str):
        """Setter for user-agent property"""
        if not isinstance(value, str):
            raise TypeError("Invalid type for User-Agent. Type str required.")

        self._client.headers["User-Agent"] = value

    @property
    def headers(self) -> httpx.Headers:
        """Returns the headers kept on the HTTP client"""
        return self._client.headers

    def headers_for_host(self, hostname: str) -> httpx.Headers:
        """Returns the headers kept on the HTTP client, without those given by the operator if the host may not
        receive them (see OperatorHeadersGuard)"""
        if self.headers_guard is None or self.headers_guard.is_allowed(hostname):
            return httpx.Headers(self._client.headers)
        return self.headers_guard.public_headers(self._client.headers)

    @property
    def cookie_jar(self):
        """Getter for session cookies (returns a Cookies object)"""
        return self._client.cookies.jar

    @retry(delay=1, times=3)
    async def async_get(
            self,
            resource: web.Request,
            follow_redirects: bool = False,
            headers: dict = None,
            stream: bool = False,
            timeout: float = None,
            allow_offsite_redirects: bool = False,
            *,
            max_size: Optional[int] = None,
    ) -> Response:
        """Fetch the given url, returns a Response object on success, None otherwise.
        If None is returned, the error code can be obtained using the error_code property.

        @param resource: URL to get.
        @type resource: web.Request
        @param follow_redirects: If set to True, responses with a 3XX code and a Location header will be followed
            as long as they stay on the same host or within the scan scope (see is_redirect_allowed).
        @type follow_redirects: bool
        @param headers: Dictionary of additional headers to send with the request.
        @type headers: dict
        @type stream: bool
        @type timeout: float
        @param allow_offsite_redirects: Follow redirects wherever they go. Only for URLs chosen by the operator
            or resources that are not the scanned target.
        @type allow_offsite_redirects: bool
        @param max_size: Bytes to keep from the body once decompressed, the rest is not read. The limit of the
            crawler configuration is used by default, 0 means no limit (for resources that are not the target).
        @type max_size: int
        @rtype: Response
        """
        request_specific_headers = resource.headers.copy()
        if "cookie" in request_specific_headers:
            del request_specific_headers["cookie"]
        final_headers = merge_headers(self._client.headers, request_specific_headers, headers or {})

        timeout = self.timeout if timeout is None else httpx.Timeout(timeout)
        max_size = self.max_page_size if max_size is None else max_size
        try:
            final_httpx_request = self._client.build_request(
                "GET", resource.url, headers=final_headers, timeout=timeout
            )
            self._set_target(final_httpx_request, resource)
        except UnicodeEncodeError as exc:
            raise httpx.InvalidURL(f"Request contains non-encodable characters: {exc}") from exc
        resource.set_sent_headers(final_httpx_request.headers)

        try:
            response = await self._send(
                final_httpx_request, stream, follow_redirects, allow_offsite_redirects, max_size
            )
        except httpx.TransportError as exception:
            if "Read timed out" in str(exception):
                raise httpx.ReadTimeout("Request time out", request=final_httpx_request)

            raise exception
        except ssl.SSLError as exception:
            raise httpx.ConnectError(str(exception), request=final_httpx_request) from exception
        except httpx.RequestError:
            raise
        except Exception as exception:
            raise httpx.ConnectError(repr(exception), request=final_httpx_request) from exception

        return Response(response, max_size=max_size)

    @retry(delay=1, times=3)
    async def async_request(
            self,
            method: str,
            form: web.Request,
            follow_redirects: bool = False,
            headers: dict = None,
            stream: bool = False,
            timeout: float = None,
            allow_offsite_redirects: bool = False,
            *,
            max_size: Optional[int] = None,
    ) -> Response:
        """Submit the given form, returns a Response on success, None otherwise.

        @type method: str
        @type form: web.Request
        @type follow_redirects: bool
        @type headers: dict
        @type stream: bool
        @type timeout: float
        @rtype: Response
        """
        request_specific_headers = form.headers.copy()
        if "cookie" in request_specific_headers:
            del request_specific_headers["cookie"]
        form_headers = merge_headers(self._client.headers, request_specific_headers)

        if form.enctype and not form.is_multipart:
            form_headers.setdefault("Content-Type", form.enctype)

        if isinstance(headers, (dict, httpx.Headers)) and headers:
            form_headers = merge_headers(form_headers, headers)

        max_size = self.max_page_size if max_size is None else max_size

        if form.referer:
            set_raw_header(form_headers, "referer", form.referer.encode("utf-8", "surrogatepass"))

        if form.is_multipart or "urlencoded" in form.enctype:
            file_params = form.file_params
        else:
            file_params = None

        content = None
        post_params = None

        try:
            if form.is_multipart:
                if form.post_params_ref:
                    post_params = _group_multipart_fields(form.post_params_ref)
            else:
                # The request is its own serializer: the body is sent as it describes it
                content = form.body_bytes or None
                if content and isinstance(form.post_params_ref, list):
                    # httpx used to set it when it encoded the form itself
                    form_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

            final_httpx_request = self._client.build_request(
                method,
                form.url,
                data=post_params,  # multipart fields only, grouped by name
                content=content,
                files=file_params,
                headers=form_headers,
                timeout=self.timeout if timeout is None else httpx.Timeout(timeout)
            )
            self._set_target(final_httpx_request, form)
        except UnicodeEncodeError as exc:
            raise httpx.InvalidURL(f"Request contains non-encodable characters: {exc}") from exc
        form.set_sent_headers(final_httpx_request.headers)

        try:
            response = await self._send(
                final_httpx_request, stream, follow_redirects, allow_offsite_redirects, max_size
            )
        except httpx.TransportError as exception:
            if "Read timed out" in str(exception):
                raise httpx.ReadTimeout("Request time out", request=final_httpx_request)

            raise exception
        except ssl.SSLError as exception:
            raise httpx.ConnectError(str(exception), request=final_httpx_request) from exception
        except httpx.RequestError:
            raise
        except Exception as exception:
            raise httpx.ConnectError(repr(exception), request=final_httpx_request) from exception

        return Response(response, max_size=max_size)

    async def async_send(
            self,
            request: web.Request,
            headers: dict = None,
            follow_redirects: bool = False,
            stream: bool = False,
            timeout: float = None,
            allow_offsite_redirects: bool = False,
            *,
            max_size: Optional[int] = None,
    ) -> Response:
        if request.method == "GET":
            return await self.async_get(
                request,
                headers=headers,
                follow_redirects=follow_redirects,
                stream=stream,
                timeout=timeout,
                allow_offsite_redirects=allow_offsite_redirects,
                max_size=max_size,
            )

        return await self.async_request(
            request.method,
            request,
            headers=headers,
            follow_redirects=follow_redirects,
            stream=stream,
            timeout=timeout,
            allow_offsite_redirects=allow_offsite_redirects,
            max_size=max_size,
        )

    async def close(self):
        await self._client.aclose()
