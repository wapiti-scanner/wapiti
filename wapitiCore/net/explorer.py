#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2026 Nicolas SURRIBAS
# Copyright (C) 2024 Cyberwatch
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
import asyncio
from collections import defaultdict
import hashlib
import json
import math
import random
import string
from typing import Dict, Tuple, List, Optional, AsyncIterator, Deque, Set, Mapping
import re
from http.cookiejar import CookieJar

# Third-parties
import httpx

# Internal libraries
from wapitiCore.net import web

from wapitiCore.net.response import Response
from wapitiCore.net import Request, make_absolute
from wapitiCore.parsers.html_parser import Html
from wapitiCore.parsers.javascript import extract_js_redirections
from wapitiCore.main.log import logging, log_verbose
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net import jsparser_angular
from wapitiCore.net.scope import Scope, wildcard_translate
from wapitiCore.net.soft_404 import is_false_positive, probe_dir_name
from wapitiCore.net.web import urlparse

MIME_TEXT_TYPES = ('text/', 'application/xml')
# Limit page size to 2MB
MAX_PAGE_SIZE = 2097152

# Maximum number of times a same parameter name is kept in a crawled URL.
# Some applications generate links that keep appending the same parameter
# (e.g. ...&sel=3&sel=2&sel=1). Following them would produce ever-growing URLs
# that never repeat, so the crawler would loop forever (issue #252). Capping the
# occurrences bounds the URL and lets the crawler recognize an already-seen request.
MAX_PARAMETER_OCCURRENCES = 5

# Maximum number of distinct raw request bodies admitted per endpoint, the endpoint being
# identified by (method, origin + path, normalized content-type). A JSON, XML or GraphQL body
# is stored as a plain string, so `Request.parameters_count` is 0 and the pattern it belongs to
# has no key: the per-pattern budget of `has_too_many_parameters` never applies to it. Without
# this second budget every distinct body sent to the same URL would be a separate request,
# persisted then attacked by every module, so an endpoint receiving telemetry or GraphQL
# payloads would make the crawl grow without limit. Kept internal (no CLI, no setter): the
# crawler must not be able to grow back an unbounded number of raw-body variants.
MAX_RAW_BODIES_PER_ENDPOINT = 10

COMMON_PAGE_EXTENSIONS = {
    'php', 'html', 'htm', 'xml', 'xhtml', 'xht', 'xhtm', 'cgi',
    'asp', 'aspx', 'php3', 'php4', 'php5', 'txt', 'shtm',
    'shtml', 'phtm', 'phtml', 'jhtml', 'pl', 'jsp', 'cfm', 'cfml'
}

EXCLUDED_MEDIA_EXTENSIONS = (
    # File extensions we don't want to deal with. Js files won't be in this list.
    '.7z', '.aac', '.aiff', '.au', '.avi', '.bin', '.bmp', '.cab', '.dll', '.dmp', '.ear', '.exe', '.flv', '.gif',
    '.gz', '.ico', '.image', '.iso', '.jar', '.jpeg', '.jpg', '.mkv', '.mov', '.mp3', '.mp4', '.mpeg', '.mpg', '.pdf',
    '.png', '.ps', '.rar', '.scm', '.so', '.swf', '.tar', '.tif', '.war', '.wav', '.wmv', '.zip'
)


BAD_URL_REGEX = re.compile(r"https?:/[^/]+")


def filter_query_string(
        query_string: str, bad_params: set, max_occurrences: int = MAX_PARAMETER_OCCURRENCES
) -> str:
    """Remove from a query string the parameters to ignore and the occurrences of a parameter above the limit.

    The query string is the wire form: the parameters that are kept are left untouched, byte for byte, as well
    as their order and the empty pairs. A query string with nothing to remove is returned as it was given.

    The limit prevents the crawler from following links that endlessly append the same parameter, which would
    otherwise produce ever-growing URLs (issue #252): the first occurrences are the ones that are kept."""
    counts: dict = {}
    kept = []
    for pair in query_string.split("&"):
        keep = True
        # Same decoded view as Request, which may see several parameters in a pair (a=1;b=2)
        for name, __ in web.parse_qsl(pair):
            counts[name] = counts.get(name, 0) + 1
            if name in bad_params or counts[name] > max_occurrences:
                keep = False
        if keep:
            kept.append(pair)
    return "&".join(kept)


def remove_forbidden_parameters(request: Request, bad_params: set) -> Request:
    """Return a request made from a form without the parameters to ignore in its query string.

    The fields of a GET form and the query string of a form action end up in the URL, like the parameters
    of a link: they get the same filtering. The query string is filtered in its wire form, the body is kept."""
    if not any(name in bad_params for name, __ in request.get_params_ref):
        return request

    query_string = filter_query_string(request.query, bad_params, max_occurrences=len(request.get_params_ref))
    url = request.path
    if query_string:
        url += f"?{query_string}"

    return Request(
        url,
        method=request.method,
        post_params=request.post_params,
        file_params=request.file_params,
        encoding=request.encoding,
        referer=request.referer,
        link_depth=request.link_depth,
        enctype=request.enctype,
    )


class Explorer:
    def __init__(
            self,
            crawler_configuration: CrawlerConfiguration,
            scope: Scope,
            stop_event: asyncio.Event,
            parallelism: int = 8
    ):
        self._crawler = AsyncCrawler.with_configuration(crawler_configuration)
        self._scope = scope
        self._max_depth = 20
        self._max_page_size = MAX_PAGE_SIZE
        self._bad_params = set()
        self._max_per_depth = 0
        self._max_files_per_dir = 0
        self._qs_limit = 0
        self._hostnames = set()
        self._regexes = []
        self._processed_requests = set()
        self._cookiejar = CookieJar()

        # Locking required for writing to the following structures
        self._file_counts = defaultdict(int)
        self._pattern_counts = defaultdict(int)
        # Distinct raw request bodies already admitted, per (method, origin + path, content-type).
        # Only 16-byte digests are kept and a rejected body is never stored, so this state stays
        # bounded by MAX_RAW_BODIES_PER_ENDPOINT per endpoint.
        self._raw_body_counts: Dict[Tuple[str, str, str], Set[bytes]] = {}
        # One soft-404 probe task per directory, cached so concurrent requests share it
        # instead of each firing their own (not persisted across --resume-crawl: re-probing
        # a handful of directories on resume is cheap, and asyncio Task/Response objects
        # aren't picklable anyway).
        self._dir_probes: Dict[str, asyncio.Task] = {}
        # Corresponding lock
        self._shared_lock = asyncio.Lock()

        # Semaphore used to limit parallelism
        self._sem = asyncio.Semaphore(parallelism)
        # Event to stop processing tasks
        self._stopped = stop_event

        self._max_tasks = min(parallelism, 32)

    @property
    def max_depth(self) -> int:
        return self._max_depth

    @max_depth.setter
    def max_depth(self, value: int):
        self._max_depth = value

    @property
    def max_page_size(self) -> int:
        return self._max_page_size

    @max_page_size.setter
    def max_page_size(self, value: int):
        self._max_page_size = value

    @property
    def forbidden_parameters(self) -> set:
        return self._bad_params

    @forbidden_parameters.setter
    def forbidden_parameters(self, value: set):
        self._bad_params = value

    @property
    def max_requests_per_depth(self) -> int:
        return self._max_per_depth

    @max_requests_per_depth.setter
    def max_requests_per_depth(self, value: int):
        self._max_per_depth = value

    @property
    def max_files_per_dir(self) -> int:
        return self._max_files_per_dir

    @max_files_per_dir.setter
    def max_files_per_dir(self, value: int):
        self._max_files_per_dir = value

    @property
    def qs_limit(self) -> int:
        return self._qs_limit

    @qs_limit.setter
    def qs_limit(self, value: int):
        self._qs_limit = value

    def save_state(self, state_file: str):
        """Persist the crawler limits as JSON so they survive a suspend/resume of the scan."""
        with open(state_file, "w", encoding="utf-8") as file_data:
            json.dump(
                {
                    "file_counts": dict(self._file_counts),
                    "pattern_counts": dict(self._pattern_counts),
                    "hostnames": sorted(self._hostnames),
                    "raw_body_counts": self._raw_body_state()
                },
                file_data
            )

    def load_saved_state(self, state_file: str):
        """Restore the crawler limits saved by save_state. A missing or unreadable file means a fresh state."""
        try:
            with open(state_file, "r", encoding="utf-8") as file_data:
                data = json.load(file_data)

            file_counts = defaultdict(int, data["file_counts"])
            pattern_counts = defaultdict(int, data["pattern_counts"])
            hostnames = set(data["hostnames"])
            # State files written before this budget existed have no such key: they are read as
            # an empty budget. A damaged budget raises like any other damaged field, so the whole
            # file is ignored below and the caller keeps its own (fresh or current) state.
            raw_body_counts = self._parse_raw_body_state(data.get("raw_body_counts", []))
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, KeyError):
            logging.warning("[!] Ignoring unreadable crawler state file %s", state_file)
            return

        self._file_counts = file_counts
        self._pattern_counts = pattern_counts
        self._hostnames = hostnames
        self._raw_body_counts = raw_body_counts

    def is_forbidden(self, candidate_url: str):
        return any(regex.match(candidate_url) for regex in self._regexes)

    def _has_too_many_parameters(self, request: Request, pattern_counts: Mapping[str, int]) -> bool:
        if self._qs_limit and request.parameters_count:
            try:
                if pattern_counts.get(request.pattern, 0) >= 220 / (
                    math.exp(request.parameters_count * self._qs_limit) ** 2
                ):
                    return True
            except OverflowError:
                # Oh boy... that's not good to try to attack a form with more than 600 input fields
                # but I guess insane mode can do it as it is insane
                return True
        return False

    def has_too_many_parameters(self, request: Request) -> bool:
        return self._has_too_many_parameters(request, self._pattern_counts)

    @staticmethod
    def _raw_body_bucket(request: Request) -> Optional[Tuple[str, str, str]]:
        """Return the budget key of a raw-body request, or None when it carries no raw body.

        Only a plain string body is a raw body: urlencoded and multipart bodies are kept as
        parameter lists and requests without a body have none, so both keep going through the
        per-pattern budget and are never affected by this one. `Request.path` is the resource
        path including scheme and netloc, which isolates endpoints of different origins.
        """
        post_params = request.post_params_ref
        if not isinstance(post_params, str):
            return None

        # Parameters of a content type (charset, boundary...) are not part of the media type:
        # "application/json; charset=utf-8" and "application/json" share the same budget.
        content_type = request.enctype.split(";", 1)[0].strip().lower()
        return request.method, request.path, content_type

    def has_enough_raw_bodies(self, request: Request) -> bool:
        """Return True when the request must be dropped because its endpoint already has
        MAX_RAW_BODIES_PER_ENDPOINT distinct raw bodies.

        The body is admitted exactly when this method returns False: at least one entry is added
        to `_raw_body_counts` for it. A body already admitted for the same endpoint is not
        counted twice (the existing request identity keeps deduplicating it) and a rejected body
        stores nothing, so it cannot be persisted nor attacked and does not hold a slot.
        """
        bucket = self._raw_body_bucket(request)
        if bucket is None:
            return False

        digest = hashlib.blake2b(request.body_bytes, digest_size=16).digest()
        admitted = self._raw_body_counts.get(bucket)
        if admitted is None:
            admitted = self._raw_body_counts[bucket] = set()
        elif digest in admitted:
            # Same body for the same endpoint: not a new variant, so it takes no extra budget.
            return False

        if len(admitted) >= MAX_RAW_BODIES_PER_ENDPOINT:
            return True

        admitted.add(digest)
        return False

    def _raw_body_state(self) -> List[dict]:
        """JSON form of the raw body budget.

        The in-memory state is keyed by tuples and holds bytes, neither of which JSON can carry:
        each bucket becomes one explicit record whose digests are the 32 lowercase hex digits of
        the digest, sorted so that the same state always produces the same file.
        """
        return [
            {
                "method": method,
                "path": path,
                "media_type": media_type,
                "digests": [digest.hex() for digest in sorted(admitted)]
            }
            for (method, path, media_type), admitted in sorted(self._raw_body_counts.items())
        ]

    @staticmethod
    def _parse_raw_body_state(records) -> Dict[Tuple[str, str, str], Set[bytes]]:
        """Rebuild the raw body budget from the records written by `_raw_body_state`.

        Only the shape written above is understood: a list of records whose method, path and
        media type are strings, digests that decode to 16 bytes, and no bucket above the cap.
        Anything else raises so that `load_saved_state` can ignore the whole file instead of
        resuming from a partial budget (a bad key type would also break `save_state` later).
        """
        if not isinstance(records, list):
            raise ValueError(f"raw_body_counts must be a list, got {type(records).__name__}")

        buckets: Dict[Tuple[str, str, str], Set[bytes]] = {}
        for record in records:
            if not isinstance(record, dict):
                raise ValueError(f"raw_body_counts record must be an object, got {type(record).__name__}")

            method, path, media_type = record["method"], record["path"], record["media_type"]
            if not all(isinstance(value, str) for value in (method, path, media_type)):
                raise ValueError("raw_body_counts record fields must be strings")

            admitted = buckets.setdefault((method, path, media_type), set())
            for digest in record["digests"]:
                value = bytes.fromhex(digest)
                if len(value) != 16:
                    raise ValueError("raw_body_counts digest is not a 16 byte hex string")
                admitted.add(value)

            if len(admitted) > MAX_RAW_BODIES_PER_ENDPOINT:
                raise ValueError(
                    f"raw_body_counts holds more than {MAX_RAW_BODIES_PER_ENDPOINT} digests for one endpoint"
                )

        return buckets

    def extract_links(self, response: Response, request) -> List:
        js_links = []
        allowed_links = []

        new_requests = []

        if response.is_redirect and self._scope.check(response.redirection_url):
            allowed_links.append(response.redirection_url)

        if "/x-javascript" in response.type or "/x-js" in response.type or "/javascript" in response.type:
            js_links = extract_js_redirections(response.content)
            js_links += jsparser_angular.JsParserAngular(response.url, response.content).get_links()

        elif response.type.startswith(MIME_TEXT_TYPES):
            html = Html(response.content, response.url)
            allowed_links.extend(self._scope.filter(html.links))
            allowed_links.extend(self._scope.filter(html.js_redirections + html.html_redirections))

            for extra_url in self._scope.filter(html.extra_urls):
                parts = urlparse(extra_url)
                # There are often css and js URLs with useless parameters like version or random number
                # used to prevent caching in browser. So let's exclude those extensions
                if parts.path.endswith(".css"):
                    continue

                if parts.path.endswith(".js") and parts.query:
                    # For JS script, allow to process them but remove parameters
                    allowed_links.append(extra_url.split("?")[0])
                    continue

                allowed_links.append(extra_url)

            for form in html.iter_forms():
                for form_request in form.to_requests():
                    form_request = remove_forbidden_parameters(form_request, self._bad_params)
                    if self._scope.check(form_request):
                        if form_request.hostname not in self._hostnames:
                            form_request.link_depth = 0
                        else:
                            form_request.link_depth = request.link_depth + 1

                        new_requests.append(form_request)

        for url in js_links:
            if url:
                url = make_absolute(response.url, url)
                if url and self._scope.check(url):
                    allowed_links.append(url)

        for new_url in list(allowed_links):
            if "?" in new_url:
                path_only = new_url.split("?")[0]
                if path_only not in allowed_links and self._scope.check(path_only):
                    allowed_links.append(path_only)

        for new_url in set(allowed_links):
            if new_url == "":
                continue

            if self.is_forbidden(new_url):
                continue

            if "?" in new_url:
                path, query_string = new_url.split("?", 1)
                # The query string is kept as the page gave it: Request sends it as is
                query_string = filter_query_string(query_string, self._bad_params)
                if query_string:
                    path += f"?{query_string}"
            elif new_url.endswith(EXCLUDED_MEDIA_EXTENSIONS):
                # exclude static media files
                continue
            else:
                path = new_url

            if response.is_directory_redirection and new_url == response.redirection_url:
                depth = request.link_depth
            else:
                depth = request.link_depth + 1

            new_requests.append(web.Request(path, link_depth=depth))

        return new_requests

    async def _probe_dir_soft_404(self, dir_name: str) -> Response:
        """Fetch an improbable resource in `dir_name` to learn how the server answers
        unknown paths there (soft 404 / SPA catch-all page, see issue #808)."""
        suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
        invalid_resource = web.Request(dir_name + "zqxj" + suffix)
        return await self._crawler.async_send(invalid_resource)

    async def _get_soft_404_response(self, dir_name: str) -> Optional[Response]:
        """Return the cached soft-404 baseline response for `dir_name`, probing it
        once (the first caller starts the probe, later callers for the same
        directory await the same task instead of firing their own).

        The lock only guards the dict lookup/insertion, never the network call
        itself: holding a shared lock across an await on a HTTP request would
        serialize every concurrent task in the crawler behind that single probe
        (this is why the previous attempt at this feature was reverted, see #132).
        """
        dir_name = probe_dir_name(dir_name)
        async with self._shared_lock:
            task = self._dir_probes.get(dir_name)
            if task is None:
                task = asyncio.create_task(self._probe_dir_soft_404(dir_name))
                self._dir_probes[dir_name] = task

        try:
            return await task
        except (ConnectionError, httpx.RequestError):
            # Could not establish a baseline for this directory: fail open, every
            # response there will be treated as a legitimate resource.
            return None

    async def _async_analyze(self, request, is_seed: bool = False) -> Tuple[bool, List, Optional[Response]]:
        async with self._sem:
            self._processed_requests.add(request)  # thread safe

            log_verbose(f"[+] {request}")

            dir_name = request.dir_name
            # Started concurrently with the real request below (not awaited yet): the
            # only extra latency this can add is for the very first request landing in
            # a given directory, and even then it is bounded by max(probe, request)
            # rather than their sum.
            soft_404_task = asyncio.ensure_future(self._get_soft_404_response(dir_name))

            self._hostnames.add(request.hostname)

            resource_url = request.url

            try:
                response: Response = await self._crawler.async_send(request, stream=True)
            except (TypeError, UnicodeDecodeError) as exception:
                logging.debug("%s with URL %s", exception, resource_url)  # debug
                return False, [], None
            except (ConnectionError, httpx.RequestError) as error:
                logging.error("[!] %s with URL %s", error.__class__.__name__, resource_url)
                return False, [], None

            if self._max_files_per_dir:
                async with self._shared_lock:
                    self._file_counts[dir_name] += 1

            if self._qs_limit and request.parameters_count:
                async with self._shared_lock:
                    self._pattern_counts[request.pattern] += 1

            # Above this line we need the content of the page. As we are in stream mode, we must force reading the body.
            try:
                await response.read()
            finally:
                await response.close()

            if request.link_depth == self._max_depth:
                # We are at the edge of the depth, so next links will have depth + 1 so to need to parse the page.
                return True, [], response

            # Sur les ressources statiques le content-length est généralement indiqué
            if self._max_page_size > 0:
                if response.raw_size > self._max_page_size:
                    return False, [], response

            not_found_response = await soft_404_task
            if (
                not is_seed
                and not_found_response is not None
                and is_false_positive(response, not_found_response)
            ):
                # Same status/body (or same redirect target) as an improbable path in the
                # same directory: this is a soft 404 or a SPA catch-all page, not a real
                # resource. Don't persist it and don't extract links from it either, or
                # the crawler would keep rediscovering the same shell page forever.
                # Requests explicitly given as scan targets (is_seed) are never dropped
                # this way, even if the target itself happens to be a catch-all page.
                log_verbose(f"[~] {request} looks like a soft 404 / catch-all page, skipping")
                return False, [], response

            await asyncio.sleep(0)
            resources = self.extract_links(response, request)
            # TODO: there's more situations where we would not want to attack the resource... must check this

            return True, resources, response

    async def async_explore(
            self,
            to_explore: Deque[Request],
            excluded_urls: list = None
    ) -> AsyncIterator[Tuple[Request, Response]]:
        """Explore a single TLD or the whole Web starting with a URL

        @param to_explore: A list of Request of URLs (str) to scan the scan with.
        @type to_explore: list
        @param excluded_urls: A list of URLs to skip. Request objects or strings which may contain wildcards.
        @type excluded_urls: list

        @rtype: generator
        """
        if isinstance(excluded_urls, list):
            for bad_request in excluded_urls:
                if isinstance(bad_request, str):
                    self._regexes.append(wildcard_translate(bad_request))
                elif isinstance(bad_request, web.Request):
                    self._processed_requests.add(bad_request)

        if self._max_depth < 0:
            return

        task_to_request = {}
        # Shadow set for O(1) lookups on to_explore deque
        to_explore_set = set(to_explore)
        # URLs explicitly given to this call (CLI targets, or previously saved but not yet
        # browsed URLs on --resume-crawl) must always be kept regardless of the soft-404
        # check below, or a SPA target whose real pages all look like its own catch-all
        # page would end up with nothing crawled at all.
        seed_requests = frozenset(to_explore_set)

        while True:
            while to_explore:
                # Concurrent tasks are limited through the use of the semaphore, BUT we don't want the to_explore
                # queue to be empty everytime (as we may need to extract remaining URLs) and overload the event loop
                # with pending tasks.
                if len(task_to_request) > self._max_tasks:
                    break

                if self._stopped.is_set():
                    break

                request = to_explore.popleft()
                to_explore_set.discard(request)

                if request in self._processed_requests:
                    continue

                resource_url = request.url
                if request.link_depth > self._max_depth:
                    continue

                dir_name = request.dir_name
                if self._max_files_per_dir and self._file_counts[dir_name] >= self._max_files_per_dir:
                    continue

                # Won't enter if qs_limit is 0 (aka insane mode)
                if self.has_too_many_parameters(request):
                    continue

                if self.is_forbidden(resource_url):
                    continue

                # Admission happens after every existing rejection (deduplication, depth, file
                # budget, parameters, exclusions) and before the request is sent, so a dropped
                # raw body costs no request, is never yielded, persisted nor attacked.
                if self.has_enough_raw_bodies(request):
                    continue

                task = asyncio.create_task(self._async_analyze(request, request in seed_requests))
                task_to_request[task] = request

            if task_to_request:
                done, __ = await asyncio.wait(
                    task_to_request,
                    timeout=0.25,
                    return_when=asyncio.FIRST_COMPLETED
                )
            else:
                done = []

            # process any completed task
            for task in done:
                request = task_to_request[task]
                try:
                    success: bool
                    resources: List
                    response: Response
                    success, resources, response = await task
                except Exception as exception:    # pylint: disable=broad-except
                    logging.error("%s generated an exception: %s", request, exception.__class__.__name__)
                else:
                    if success:
                        yield request, response

                    accepted_urls = 0
                    for unfiltered_request in resources:
                        if BAD_URL_REGEX.search(unfiltered_request.file_path):
                            # Malformed link due to HTML issues
                            continue

                        if not self._scope.check(unfiltered_request):
                            continue

                        if unfiltered_request.hostname not in self._hostnames:
                            unfiltered_request.link_depth = 0

                        if (
                            unfiltered_request not in self._processed_requests
                            and unfiltered_request not in to_explore_set
                        ):
                            to_explore.append(unfiltered_request)
                            to_explore_set.add(unfiltered_request)
                            accepted_urls += 1

                # remove the now completed task
                del task_to_request[task]

            if not task_to_request and (self._stopped.is_set() or not to_explore):
                break

    async def clean(self):
        self._cookiejar = self._crawler.cookie_jar
        await self._crawler.close()

    @property
    def cookie_jar(self):
        return self._cookiejar
