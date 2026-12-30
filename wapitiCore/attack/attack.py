#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2008-2023 Nicolas Surribas
# Copyright (C) 2022-2024 Cyberwatch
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
import copy
import dataclasses
import os
from os.path import splitext
from urllib.parse import quote
from collections import defaultdict
from enum import Enum, Flag, auto
import random
from binascii import hexlify
from typing import (
    Optional,
    Iterator,
    Tuple,
    List,
    Callable,
    Union,
    Iterable,
    Type,
    Protocol,
    Sequence,
    Set,
)
import json
from importlib.resources import files

from httpx import ReadTimeout, RequestError

from wapitiCore.definitions import FindingBase
from wapitiCore.net.web import encode_payload, urlparse
from wapitiCore.model import PayloadInfo
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.language.vulnerability import (
    CRITICAL_LEVEL,
    HIGH_LEVEL,
    MEDIUM_LEVEL,
    LOW_LEVEL,
    INFO_LEVEL,
)
from wapitiCore.net.response import Response
from wapitiCore.net.sql_persister import SqlPersister
from wapitiCore.net import Request
from wapitiCore.mutation.json_mutator import get_item, set_item, find_injectable, is_too_deep
from wapitiCore.mutation import xml_mutator


# File extensions to attempt to upload for XXE
XXE_FILE_EXTENSIONS = ("svg", "xml")

# How many parameters sharing the same name are attacked in a request (--max-same-name, 0 for no limit).
# They are usually handled by the same code: attacking the 100 checkboxes of a list multiplies the requests by 100.
DEFAULT_MAX_SAME_NAME = 2


class PayloadType(Enum):
    pattern = 1
    time = 2
    get = 3
    post = 4
    file = 5
    xss_closing_tag = 6
    xss_non_closing_tag = 7


class ParameterSituation(Flag):
    QUERY_STRING = auto()
    POST_BODY = auto()
    MULTIPART = auto()
    HEADERS = auto()
    JSON_BODY = auto()
    XML_BODY = auto()


@dataclasses.dataclass
class Parameter:
    name: str
    situation: ParameterSituation

    @property
    def is_qs_injection(self) -> bool:
        return not self.name and self.situation == ParameterSituation.QUERY_STRING

    @property
    def display_name(self) -> str:
        return "QUERY_STRING" if self.is_qs_injection else self.name


PayloadCallback = Callable[
    [Optional[Request], Optional[Parameter]], Iterable[PayloadInfo]
]
PayloadSource = Union[List[PayloadInfo], PayloadCallback]

COMMON_ANNOYING_PARAMETERS = (
    "__VIEWSTATE",
    "__VIEWSTATEENCRYPTED",
    "__VIEWSTATEGENERATOR",
    "__EVENTARGUMENT",
    "__EVENTTARGET",
    "__EVENTVALIDATION",
    "ASPSESSIONID",
    "ASP.NET_SESSIONID",
    "JSESSIONID",
    "CFID",
    "CFTOKEN",
)


def random_string(prefix: str = "w", length: int = 10) -> str:
    """Create a random unique ID that will be used to test injection."""
    # doesn't uppercase letters as BeautifulSoup make some data lowercase
    code = prefix + "".join(
        [
            random.choice("0123456789abcdefghjijklmnopqrstuvwxyz")
            for __ in range(0, length - len(prefix))
        ]
    )
    return code


def valid_release_assets(release) -> List[dict]:
    """List the files of a release returned by the GitHub API, ignoring malformed entries"""
    assets = release.get("assets") if isinstance(release, dict) else None
    if not isinstance(assets, list):
        return []

    return [
        asset for asset in assets
        if isinstance(asset, dict)
        and isinstance(asset.get("name"), str)
        and isinstance(asset.get("browser_download_url"), str)
    ]


class AttackProtocol(Protocol):
    name: str
    do_get: bool
    do_post: bool
    PRIORITY: int


class Attack(AttackProtocol):
    """This class represents an attack, it must be extended	for any class which implements a new type of attack"""

    name = "attack"

    do_get = True
    do_post = True
    parallelize_attacks = False
    # Whether the HTTP responses produced by this module are fed to the passive modules
    # (e.g. to catch a stack trace triggered by a payload). High-volume / low-value modules
    # (brute-force, discovery, fingerprinting, time-based blind SQL) opt out by setting it to False.
    passive_scan_responses = True

    # List of modules (strings) that must be launched before the current module
    # Must be defined in the code of the module
    require = []

    DATA_DIR = str(files("wapitiCore").joinpath("data", "attacks"))
    HOME_DIR = os.getenv("HOME") or os.getenv("USERPROFILE") or "home"

    # Color codes
    STD = "\033[0;0m"
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    ORANGE = "\033[0;33m"
    YELLOW = "\033[1;33m"
    BLUE = "\033[1;34m"
    MAGENTA = "\033[0;35m"
    CYAN = "\033[0;36m"
    GB = "\033[0;30m\033[47m"

    allowed = [
        "php",
        "html",
        "htm",
        "xml",
        "xhtml",
        "xht",
        "xhtm",
        "asp",
        "aspx",
        "php3",
        "php4",
        "php5",
        "txt",
        "shtm",
        "shtml",
        "phtm",
        "phtml",
        "jhtml",
        "pl",
        "jsp",
        "cfm",
        "cfml",
        "py",
    ]

    # The priority of the module, from 0 (first) to 10 (last). Default is 5
    PRIORITY = 5

    def __init__(
        self,
        crawler: AsyncCrawler,
        persister: SqlPersister,
        attack_options: dict,
        crawler_configuration: CrawlerConfiguration,
    ):
        super().__init__()
        self._session_id = "".join(
            [
                random.choice("0123456789abcdefghjijklmnopqrstuvwxyz")
                for __ in range(0, 6)
            ]
        )
        self.crawler = crawler
        self.persister = persister
        self.options = attack_options
        self.crawler_configuration = crawler_configuration
        self.start = 0

        # Set of attack urls already launched in the current module
        self.attacked_get = set()
        self.attacked_post = set()
        self.network_errors = 0

        self.finished = False

        # List of modules (objects) that must be launched before the current module
        # Must be left empty in the code
        self.deps = []

    # pylint: disable=too-many-positional-arguments
    async def add_payload(
        self,
        finding_class: Type[FindingBase],
        level: int = 0,
        request: Request = None,
        parameter: Optional[str] = None,
        info: str = "",
        response: Response = None,
    ):
        await self.persister.add_payload(
            payload_type=finding_class.type(),
            module=self.name,
            category=finding_class.name(),
            level=level,
            request=request,
            parameter=parameter,
            info=info,
            wstg=finding_class.wstg_code(),
            response=response,
        )

    # Define explicit wrapper functions for each severity level
    # pylint: disable=too-many-positional-arguments
    async def add_info(
        self,
        finding_class: Type[FindingBase],
        request: Optional[Request] = None,
        parameter: Optional[str] = None,
        info: str = "",
        response: Optional[Response] = None,
    ):
        await self.add_payload(
            finding_class, INFO_LEVEL, request, parameter, info, response
        )

    # pylint: disable=too-many-positional-arguments
    async def add_low(
        self,
        finding_class: Type[FindingBase],
        request: Optional[Request] = None,
        parameter: Optional[str] = None,
        info: str = "",
        response: Optional[Response] = None,
    ):
        await self.add_payload(
            finding_class, LOW_LEVEL, request, parameter, info, response
        )

    # pylint: disable=too-many-positional-arguments
    async def add_medium(
        self,
        finding_class: Type[FindingBase],
        request: Optional[Request] = None,
        parameter: Optional[str] = None,
        info: str = "",
        response: Optional[Response] = None,
    ):
        await self.add_payload(
            finding_class, MEDIUM_LEVEL, request, parameter, info, response
        )

    # pylint: disable=too-many-positional-arguments
    async def add_high(
        self,
        finding_class: Type[FindingBase],
        request: Optional[Request] = None,
        parameter: Optional[str] = None,
        info: str = "",
        response: Optional[Response] = None,
    ):
        await self.add_payload(
            finding_class, HIGH_LEVEL, request, parameter, info, response
        )

    # pylint: disable=too-many-positional-arguments
    async def add_critical(
        self,
        finding_class: Type[FindingBase],
        request: Optional[Request] = None,
        parameter: Optional[str] = None,
        info: str = "",
        response: Optional[Response] = None,
    ):
        await self.add_payload(
            finding_class, CRITICAL_LEVEL, request, parameter, info, response
        )

    def load_require(self, dependencies: list = None):
        self.deps = dependencies

    @property
    def attack_level(self):
        return self.options.get("level", 1)

    @property
    def max_same_name(self) -> int:
        return self.options.get("max_same_name", DEFAULT_MAX_SAME_NAME)

    @property
    def dns_endpoint(self):
        return self.options.get("dns_endpoint", "dns.wapiti3.ovh")

    @property
    def internal_endpoint(self):
        return self.options.get("internal_endpoint", "https://wapiti3.ovh/")

    @property
    def external_endpoint(self):
        return self.options.get("external_endpoint", "http://wapiti3.ovh/")

    @property
    def max_attack_time(self):
        return self.options.get("max_attack_time", None)

    @property
    def cms(self):
        return self.options.get("cms", "drupal,joomla,magento,prestashop,spip,typo3,wp")

    @property
    def wapp_url(self):
        return self.options.get(
            "wapp_url",
            "https://raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/main/",
        )

    @property
    def wapp_dir(self):
        return self.options.get("wapp_dir", None)

    @property
    def proto_endpoint(self):
        parts = urlparse(self.external_endpoint)
        return parts.netloc + parts.path

    async def send_to_third_party(self, request: Request, **kwargs) -> Response:
        """Send a request to a host which is not the target (databases, Wapiti endpoints, crt.sh...).

        Unlike self.crawler, the client doesn't send the headers, cookies and HTTP credentials given
        for the target. kwargs are those of AsyncCrawler.async_send, except stream: the client is closed
        once the response is read.
        """
        configuration = self.crawler_configuration.for_third_party(request.url)
        async with AsyncCrawler.with_configuration(configuration) as crawler:
            return await crawler.async_send(request, **kwargs)

    async def must_attack(
        self,
        request: Request,  # pylint: disable=unused-argument
        response: Optional[Response] = None,  # pylint: disable=unused-argument
    ):
        if response.is_directory_redirection:
            return False

        return not self.finished

    @property
    def must_attack_query_string(self):
        return self.attack_level == 2

    async def attack(self, request: Request, response: Optional[Response] = None):
        raise NotImplementedError("Override me bro")

    def get_mutator(self):
        methods = ""
        if self.do_get:
            methods += "G"
        if self.do_post:
            methods += "PF"

        return Mutator(
            methods=methods,
            qs_inject=self.must_attack_query_string,
            skip=self.options.get("skipped_parameters"),
            max_same_name=self.max_same_name,
        )

    async def does_timeout(self, request, timeout: float = None):
        try:
            await self.crawler.async_send(request, timeout=timeout)
        except ReadTimeout:
            return True
        except RequestError:
            pass
        return False


def is_skipped(name: str, skip_list: Set[str]) -> bool:
    """Tell if the user asked not to attack this parameter: ids[] can be given as such or as in a URL, ids%5B%5D."""
    return bool(skip_list) and (name in skip_list or quote(name, errors="replace") in skip_list)


def positions_to_attack(params: Sequence, max_same_name: int) -> List[int]:
    """Give the positions of the parameters to attack, with at most max_same_name positions for each name.

    The first ones and the last one are kept: when a parameter is repeated, some servers read the first value
    and others the last one. With a limit of 1, it is the last one. 0 means no limit."""
    positions_by_name = defaultdict(list)
    for i, param in enumerate(params):
        positions_by_name[param[0]].append(i)

    wanted = []
    for positions in positions_by_name.values():
        if max_same_name and len(positions) > max_same_name:
            positions = positions[:max_same_name - 1] + positions[-1:]
        wanted.extend(positions)
    return sorted(wanted)


def with_payload(payload_info: PayloadInfo, payload: str) -> PayloadInfo:
    """Give a copy of the payload with its placeholders filled.

    The payload given by the module is left as it is: it may come from a list used again for the next
    parameter, which would then get the value ([VALUE]) or the name of the previous one."""
    filled = copy.copy(payload_info)
    filled.payload = payload
    return filled


class Mutator:
    # pylint: disable=too-many-positional-arguments
    def __init__(
        self,
        methods="FGP",
        qs_inject=False,
        parameters=None,  # Restrict attack to a whitelist of parameters
        skip=None,  # Must not attack those parameters (blacklist)
        max_same_name: int = DEFAULT_MAX_SAME_NAME,
    ):
        self._mutate_get = "G" in methods.upper()
        self._mutate_file = "F" in methods.upper()
        self._mutate_post = "P" in methods.upper()
        self._qs_inject = qs_inject
        self._parameters = parameters if isinstance(parameters, list) else []
        # A new set: the one given is shared by all the modules
        self._skip_list = (skip if isinstance(skip, set) else set()) | set(COMMON_ANNOYING_PARAMETERS)
        self._max_same_name = max_same_name
        self._attack_hashes = set()
        self._json_attack_hashes = set()
        self._xml_attack_hashes = set()

    def _mutate_urlencoded_multipart(
        self, request: Request, payloads: PayloadSource
    ) -> Iterator[Tuple[Request, Parameter, PayloadInfo]]:
        get_params = request.get_params
        post_params = request.post_params
        file_params = request.file_params

        # On a raw body (JSON, XML, plain text...) we exclude post and file parameters as it won't work with
        # this mutator: the body is a string, not a list of parameters.
        # Still it may be interesting to fuzz the query string
        all_params = (
            [get_params] if isinstance(post_params, str) else [get_params, post_params, file_params]
        )
        for params_list in all_params:
            parameter_situation = None
            wire_situation = ""
            if params_list is get_params:
                parameter_situation = ParameterSituation.QUERY_STRING
                wire_situation = "GET"
                if not self._mutate_get:
                    continue
            elif params_list is post_params:
                parameter_situation = ParameterSituation.POST_BODY
                wire_situation = "POST"
                if not self._mutate_post:
                    continue
            elif params_list is file_params:
                parameter_situation = ParameterSituation.MULTIPART
                wire_situation = "FILE"
                if not self._mutate_file:
                    continue

            for i in positions_to_attack(params_list, self._max_same_name):
                param_name = quote(params_list[i][0])

                if is_skipped(params_list[i][0], self._skip_list):
                    continue

                if self._parameters and param_name not in self._parameters:
                    continue

                saved_value = params_list[i][1]
                if saved_value is None:
                    saved_value = ""

                if params_list is file_params:
                    params_list[i][1] = [
                        "__PAYLOAD__",
                        params_list[i][1][1],
                    ]  # second entry is file content
                else:
                    params_list[i][1] = "__PAYLOAD__"

                attack_hash = request.hash_with_params(get_params, post_params, file_params)

                if attack_hash not in self._attack_hashes:
                    self._attack_hashes.add(attack_hash)
                    parameter = Parameter(
                        name=param_name, situation=parameter_situation
                    )
                    iterator = (
                        payloads
                        if isinstance(payloads, list)
                        else payloads(request, parameter)
                    )

                    for payload_info in iterator:
                        raw_payload = payload_info.payload

                        if (
                            "[FILE_NAME]" in raw_payload
                            or "[FILE_NOEXT]" in raw_payload
                        ) and not request.file_name:
                            continue

                        # no quoting: send() will do it for us
                        raw_payload = raw_payload.replace(
                            "[FILE_NAME]", request.file_name
                        )
                        raw_payload = raw_payload.replace(
                            "[FILE_NOEXT]", splitext(request.file_name)[0]
                        )

                        if isinstance(request.path_id, int):
                            raw_payload = raw_payload.replace(
                                "[PATH_ID]", str(request.path_id)
                            )

                        raw_payload = raw_payload.replace(
                            "[PARAM_AS_HEX]",
                            hexlify(
                                param_name.encode("utf-8", errors="replace")
                            ).decode(),
                        )

                        if params_list is file_params:
                            if "[EXTVALUE]" in raw_payload:
                                if "." not in saved_value[0][:-1]:
                                    # Nothing that looks like an extension, skip the payload
                                    continue
                                raw_payload = raw_payload.replace(
                                    "[EXTVALUE]", saved_value[0].rsplit(".", 1)[-1]
                                )

                            # Injection takes place on the filename here
                            raw_payload = raw_payload.replace("[VALUE]", saved_value[0])
                            raw_payload = raw_payload.replace(
                                "[DIRVALUE]", saved_value[0].rsplit("/", 1)[0]
                            )
                            # The MIME type is optional: (filename, content) or (filename, content, mime_type)
                            new_value = (raw_payload, *saved_value[1:])
                        else:
                            if "[EXTVALUE]" in raw_payload:
                                if "." not in saved_value[:-1]:
                                    # Nothing that looks like an extension, skip the payload
                                    continue
                                raw_payload = raw_payload.replace(
                                    "[EXTVALUE]", saved_value.rsplit(".", 1)[-1]
                                )

                            raw_payload = raw_payload.replace("[VALUE]", saved_value)
                            raw_payload = raw_payload.replace(
                                "[DIRVALUE]", saved_value.rsplit("/", 1)[0]
                            )
                            new_value = raw_payload

                        # Only the attacked parameter changes: the others are sent like in the original request
                        evil_req = request.with_param(
                            wire_situation, i, new_value, getattr(payload_info, "encoding", None) or "standard"
                        )
                        yield evil_req, parameter, with_payload(payload_info, raw_payload)

                params_list[i][1] = saved_value

    def _mutate_query_string(
        self, request: Request, payloads: PayloadSource
    ) -> Iterator[Tuple[Request, Parameter, PayloadInfo]]:
        get_params = request.get_params
        referer = request.referer

        if not get_params and request.method == "GET" and self._qs_inject:
            attack_pattern = Request(
                f"{request.path}?__PAYLOAD__",
                method=request.method,
                referer=referer,
                link_depth=request.link_depth,
            )

            if hash(attack_pattern) not in self._attack_hashes:
                self._attack_hashes.add(hash(attack_pattern))
                parameter = Parameter(
                    name="", situation=ParameterSituation.QUERY_STRING
                )
                iterator = (
                    payloads
                    if isinstance(payloads, list)
                    else payloads(request, parameter)
                )

                for payload_info in iterator:
                    raw_payload = payload_info.payload

                    # Ignore payloads reusing existing parameter values
                    if "[VALUE]" in raw_payload:
                        continue

                    if "[DIRVALUE]" in raw_payload:
                        continue

                    if (
                        "[FILE_NAME]" in raw_payload or "[FILE_NOEXT]" in raw_payload
                    ) and not request.file_name:
                        continue

                    raw_payload = raw_payload.replace("[FILE_NAME]", request.file_name)
                    raw_payload = raw_payload.replace(
                        "[FILE_NOEXT]", splitext(request.file_name)[0]
                    )

                    if isinstance(request.path_id, int):
                        raw_payload = raw_payload.replace(
                            "[PATH_ID]", str(request.path_id)
                        )

                    raw_payload = raw_payload.replace(
                        "[PARAM_AS_HEX]", hexlify(b"QUERY_STRING").decode()
                    )

                    evil_req = Request(
                        # The query string of a URL is sent as is: the payload is encoded here, like a parameter value
                        # unless it asks for something else
                        request.path + "?" + encode_payload(
                            raw_payload, getattr(payload_info, "encoding", None) or "standard"
                        ),
                        method=request.method,
                        referer=referer,
                        link_depth=request.link_depth,
                    )

                    yield evil_req, parameter, with_payload(payload_info, raw_payload)

    @staticmethod
    def _fill_placeholders(raw_payload: str, request: Request, parameter: Parameter, saved_value) -> Optional[str]:
        """Replace the placeholders of a payload meant for a value of a raw body (JSON, XML).

        saved_value is the value that the payload takes the place of. None is returned when the payload
        cannot be used there.
        """
        # We will inject some payloads matching those keywords whatever the type of the object to overwrite
        if (
            "[FILE_NAME]" in raw_payload or "[FILE_NOEXT]" in raw_payload
        ) and not request.file_name:
            return None

        # no quoting: send() will do it for us
        raw_payload = raw_payload.replace("[FILE_NAME]", request.file_name)
        raw_payload = raw_payload.replace(
            "[FILE_NOEXT]", splitext(request.file_name)[0]
        )

        if isinstance(request.path_id, int):
            raw_payload = raw_payload.replace("[PATH_ID]", str(request.path_id))

        raw_payload = raw_payload.replace(
            "[PARAM_AS_HEX]", hexlify(parameter.name.encode("utf-8", errors="replace")).decode()
        )

        # We don't want to replace certain placeholders reusing the current value if that value is not a string
        if any(
            pattern in raw_payload for pattern in ("[EXTVALUE]", "[DIRVALUE]")
        ):
            if not isinstance(saved_value, str):
                return None

            if "[EXTVALUE]" in raw_payload:
                if "." not in saved_value[:-1]:
                    # Nothing that looks like an extension, skip the payload
                    return None
                raw_payload = raw_payload.replace(
                    "[EXTVALUE]", saved_value.rsplit(".", 1)[-1]
                )

            raw_payload = raw_payload.replace(
                "[DIRVALUE]", saved_value.rsplit("/", 1)[0]
            )

        if "[VALUE]" in raw_payload:
            # A float reads back fine; None has no sensible textual form to reuse.
            if not isinstance(saved_value, (int, float, str)):
                return None

            raw_payload = raw_payload.replace("[VALUE]", str(saved_value))

        return raw_payload

    def _is_wanted(self, parameter_name: str) -> bool:
        """Tell if a value of a raw body may be attacked given the parameters to skip and the ones to keep."""
        if is_skipped(parameter_name, self._skip_list):
            return False
        return not self._parameters or parameter_name in self._parameters

    def _mutate_json(
        self, request: Request, payloads: PayloadSource
    ) -> Iterator[Tuple[Request, Parameter, PayloadInfo]]:
        try:
            data = json.loads(request.post_params)
        except (ValueError, RecursionError):
            # ValueError: invalid JSON (JSONDecodeError), or a number of more than 4300 digits.
            # RecursionError: thousands of nested lists or objects.
            return
        except TypeError:
            # we may bump into POST/PUT/etc requests without body
            return

        # A body made of a single scalar (5, "x", null) has no place to name
        if not isinstance(data, (dict, list)) or is_too_deep(data):
            return

        injection_points = find_injectable([], data)

        for json_path in injection_points:
            parameter_name = ".".join([str(key) for key in json_path])
            if not self._is_wanted(parameter_name):
                continue

            saved_value = get_item(data, json_path)
            set_item(data, json_path, "__PAYLOAD__")
            attack_hash = hash(request.url + json.dumps(data))

            if attack_hash in self._json_attack_hashes:
                # restore the object and move to next injection point
                set_item(data, json_path, saved_value)
                continue

            self._json_attack_hashes.add(attack_hash)

            parameter = Parameter(name=parameter_name, situation=ParameterSituation.JSON_BODY)
            iterator = (
                payloads if isinstance(payloads, list) else payloads(request, parameter)
            )

            payload_info: PayloadInfo
            for payload_info in iterator:
                raw_payload = self._fill_placeholders(payload_info.payload, request, parameter, saved_value)
                if raw_payload is None:
                    continue

                set_item(data, json_path, raw_payload)

                evil_req = request.with_body(json.dumps(data))
                yield evil_req, parameter, with_payload(payload_info, raw_payload)
                # put back the previous value
                set_item(data, json_path, saved_value)

    def _mutate_xml(
        self, request: Request, payloads: PayloadSource
    ) -> Iterator[Tuple[Request, Parameter, PayloadInfo]]:
        body = request.post_params
        # A body that is not valid UTF-8 is sent from its bytes, the string being a lossy view of them:
        # we cannot rebuild it from the string
        if not isinstance(body, str) or request.body_bytes != body.encode("utf-8", "surrogatepass"):
            return

        # SOAP 1.1 services pick the operation from this header: without it they reject the request
        soap_action = request.headers.get("SOAPAction")

        for point in xml_mutator.find_injectable(body):
            if not self._is_wanted(point.path):
                continue

            attack_hash = hash(request.url + xml_mutator.set_item(body, point, "__PAYLOAD__"))
            if attack_hash in self._xml_attack_hashes:
                continue

            self._xml_attack_hashes.add(attack_hash)

            parameter = Parameter(name=point.path, situation=ParameterSituation.XML_BODY)
            iterator = (
                payloads if isinstance(payloads, list) else payloads(request, parameter)
            )

            payload_info: PayloadInfo
            for payload_info in iterator:
                raw_payload = self._fill_placeholders(payload_info.payload, request, parameter, point.value)
                if raw_payload is None:
                    continue

                try:
                    # The payload is escaped: the document stays well-formed and the server reads the payload as is
                    evil_req = request.with_body(xml_mutator.set_item(body, point, raw_payload))
                except ValueError:
                    # XML cannot hold some characters (NUL byte...), even escaped
                    continue

                if soap_action is not None:
                    evil_req.add_header("SOAPAction", soap_action)

                yield evil_req, parameter, with_payload(payload_info, raw_payload)

    def mutate(
        self, request: Request, payloads: PayloadSource
    ) -> Iterator[Tuple[Request, Parameter, PayloadInfo]]:

        yield from self._mutate_urlencoded_multipart(request, payloads)
        if request.is_json and self._mutate_post:
            yield from self._mutate_json(request, payloads)
        elif request.is_xml and self._mutate_post:
            yield from self._mutate_xml(request, payloads)

        yield from self._mutate_query_string(request, payloads)


class XXEUploadMutator:
    def __init__(self, parameters=None, skip=None, max_same_name: int = DEFAULT_MAX_SAME_NAME):
        self._attack_hashes = set()
        self._max_same_name = max_same_name
        self._parameters = parameters if isinstance(parameters, list) else []
        self._skip_list = skip if isinstance(skip, set) else set()

    def mutate(
        self, request: Request, payloads: PayloadSource
    ) -> Iterator[Tuple[Request, Parameter, PayloadInfo]]:
        for i in positions_to_attack(request.file_params_ref, self._max_same_name):
            param_name = request.file_params_ref[i][0]
            if is_skipped(param_name, self._skip_list):
                continue

            if self._parameters and param_name not in self._parameters:
                continue

            parameter = Parameter(
                name=param_name, situation=ParameterSituation.MULTIPART
            )
            iterator = (
                payloads if isinstance(payloads, list) else payloads(request, parameter)
            )
            for payload_info in iterator:
                if isinstance(payload_info, str):
                    raw_payload = payload_info
                else:
                    raw_payload = payload_info.payload

                if (
                    "[FILE_NAME]" in raw_payload or "[FILE_NOEXT]" in raw_payload
                ) and not request.file_name:
                    continue

                # no quoting: send() will do it for us
                raw_payload = raw_payload.replace("[FILE_NAME]", request.file_name)
                raw_payload = raw_payload.replace(
                    "[FILE_NOEXT]", splitext(request.file_name)[0]
                )

                if isinstance(request.path_id, int):
                    raw_payload = raw_payload.replace("[PATH_ID]", str(request.path_id))

                raw_payload = raw_payload.replace(
                    "[PARAM_AS_HEX]",
                    hexlify(param_name.encode("utf-8", errors="replace")).decode(),
                )

                for file_extension in XXE_FILE_EXTENSIONS:
                    # httpx needs bytes as content value
                    new_file = (
                        f"content.{file_extension}",
                        raw_payload.encode(errors="replace"),
                        "text/xml",
                    )

                    # Only the file changes: the rest of the request is sent like the original one
                    evil_req = request.with_param("FILE", i, new_file)
                    yield evil_req, parameter, with_payload(payload_info, raw_payload)
