#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2023-2025 Cyberwatch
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
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlunparse, urlencode
from typing import Any, Dict, List, Tuple
from uuid import uuid4

from wapiti_swagger.models import Parameter
from wapiti_swagger.parser import parse, generate_request_body_from_schema

from wapitiCore.net import Request
from wapitiCore.net.web import urlparse
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.crawler import AsyncCrawler

# Largest Swagger file downloaded from a URL, once decompressed. The URL may be served by the scanned target, which
# could otherwise send an endless body to be kept in memory. Real API descriptions stay below a few MiB.
MAX_SWAGGER_SIZE = 50 * 1024 * 1024

default_string_values = {
    "date": "2024-01-01",
    "date-time": "2023-03-03T20:35:34.32",
    "email": "wapiti2021@mailinator.com",
    "uuid": str(uuid4()),
    "hostname": "google.com",
    "ipv4": "8.8.8.8",
    "ipv6": "2a00:1450:4007:818::200e",
    "uri": "https://wapiti-scanner.github.io/",
    "url": "https://wapiti-scanner.github.io/",
    "byte": "d2FwaXRp",
    "binary": "hello there",
    "password": "Letm3in_"
}

DEFAULT_FILE = ("pix.gif", b"GIF89a", "image/gif")


# pylint: disable=too-many-return-statements
def get_value(parameter: Parameter, components: dict):
    if parameter.default is not None:
        if isinstance(parameter.default, bool):
            return str(parameter.default).lower()
        return str(parameter.default)

    # A parameter whose schema only accepts specific values (enum or const, possibly through
    # $ref, allOf, anyOf or oneOf, as FastAPI generates for Enum and optional parameters) has
    # to be sent one of them: the made-up values below ("default", "1", "true") are rejected
    # by the API, so the endpoint is never really tested. wapiti_swagger picks the value.
    schema = parameter.schema if isinstance(parameter.schema, dict) else {}
    if any(key in schema for key in ("$ref", "allOf", "anyOf", "oneOf", "enum", "const")):
        value = generate_request_body_from_schema(parameter.schema, components)
        # "default" is the example of any text: the name of the parameter may give a better one below
        if value not in (None, "default"):
            return item_to_text(value)

    if parameter.param_type == "file":
        return "pix.gif", b"GIF89a", "image/gif"
    if parameter.param_type == "integer":
        return "1"
    if parameter.param_type == "boolean":
        return "true"

    if parameter.param_type in ("string", ""):
        # check parameter allowed format first
        value = default_string_values.get(parameter.param_format)
        if value:
            return value

        if parameter.name.lower().endswith("id"):
            return "1"
        if "mail" in parameter.name.lower():
            return "wapiti2021@mailinator.com"
        if "url" in parameter.name.lower():
            return "https://wapiti-scanner.github.io/"
        if "pass" in parameter.name.lower() or "pwd" in parameter.name.lower():
            return "Letm3in_"
        if "user" in parameter.name.lower() or "log" in parameter.name.lower():
            return "alice"

        return "default"

    return "1"


def get_api_url(metadata: Dict[str, Any], base_url: str) -> str:
    base_url_parts = urlparse(base_url)
    base_path = f"{base_url_parts.path.rstrip('/')}/"
    servers = metadata.get("servers", [])
    # On a tie: absolute servers first (the last in alphabetical order), then relative ones (the first)
    candidates = sorted((server for server in servers if server.startswith(("http://", "https://"))), reverse=True)
    candidates += [
        # Not urljoin: it raises ValueError on //[{ipv6}]/ and removes the dot segments
        f"{base_url_parts.scheme}:{server}" if server.startswith("//")
        else f"{base_url_parts.scheme}://{base_url_parts.netloc}{server}"
        for server in sorted(servers) if server.startswith("/")
    ]

    def closeness(server: str) -> tuple:
        try:
            parts = urlparse(server)
        except ValueError:  # A placeholder such as [{ipv6}]: it must not prevent the use of the other servers
            return ()
        if parts.netloc != base_url_parts.netloc:
            return ()
        return parts.scheme == base_url_parts.scheme, f"{parts.path.rstrip('/')}/".startswith(base_path)

    # A file often lists production, staging and local servers: take the one being scanned, the others are out of scope
    if candidates:
        return max(candidates, key=closeness)

    scheme = sorted(metadata["schemes"])[-1] if len(metadata.get("schemes", [])) else base_url_parts.scheme
    netloc = metadata.get("host") or base_url_parts.netloc
    path = metadata.get("basePath") or base_url_parts.path

    return urlunparse((scheme, netloc, path, "", "", ""))


def item_to_text(value: Any) -> str:
    """Convert the value of a parameter or of a multipart field to text: a header must be a string for instance"""
    if value is None:
        return "default"
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (list, dict)):
        return json.dumps(value, default=str)
    # A date in a YAML file is not a string but a date object
    return str(value)


def get_multipart_params(schema: dict, components: dict) -> Tuple[List, List]:
    """Return the text fields and the files of a multipart/form-data body"""
    body = generate_request_body_from_schema(schema, components, binary_value=DEFAULT_FILE)
    post_params = []
    file_params = []
    for name, value in body.items() if isinstance(body, dict) else ():
        # Several files, or several values, are sent as repeated fields: one is enough
        if isinstance(value, list):
            value = value[0] if value else None
        if value is DEFAULT_FILE:
            file_params.append([name, value])
        else:
            # Objects are sent as JSON in a multipart field
            post_params.append([name, item_to_text(value)])
    return post_params, file_params


class Swagger:
    swagger_dict = None
    routes = None


    def __init__(self, swagger_url: str, base_url: str, crawler_configuration: CrawlerConfiguration) -> None:
        self._swagger_url = swagger_url
        self._base_url = base_url
        self._crawler_configuration = crawler_configuration

    async def get_requests(self) -> list[Request]:
        if self._swagger_url.startswith(("http://", "https://")):
            async with AsyncCrawler.with_configuration(self._crawler_configuration) as crawler:
                # URL given by the operator: follow it wherever it goes
                response = await crawler.async_get(
                    Request(self._swagger_url),
                    follow_redirects=True,
                    allow_offsite_redirects=True,
                    max_size=MAX_SWAGGER_SIZE,
                )
                if not 200 <= response.status < 300:
                    raise RuntimeError(f"Got an unexpected status code for the given swagger URL: {response.status}")
                if response.is_truncated:
                    raise RuntimeError(
                        f"The swagger file is larger than {MAX_SWAGGER_SIZE // (1024 * 1024)} MiB, download it and "
                        "give its path to --swagger"
                    )
                with TemporaryDirectory() as temp_dir:
                    # The parser knows the format from the file extension, which the URL may lack (/openapi, /)
                    suffix = Path(urlparse(self._swagger_url).path).suffix.lower()
                    if suffix not in (".json", ".yaml", ".yml"):
                        suffix = ".json" if response.content.lstrip().startswith(("{", "[")) else ".yaml"
                    temp_path = Path(temp_dir) / f"swagger{suffix}"
                    with temp_path.open("w", encoding="utf-8") as file_obj:
                        file_obj.write(response.content)

                    parsed_swagger = parse(str(temp_path))
        else:
            swagger_path = Path(self._swagger_url)
            if not swagger_path.exists():
                raise FileNotFoundError("Could not find the given swagger file")

            parsed_swagger = parse(self._swagger_url)

        api_base_url = get_api_url(parsed_swagger.metadata, self._base_url).rstrip("/")
        results = []

        for request in parsed_swagger.requests:
            headers = {}
            get_params = []
            post_params = []
            json_body = None
            file_params = None

            final_path = request.path
            content_type = "application/json"

            for parameter in request.parameters:
                if parameter.location == "body" and parameter.media_type == "multipart/form-data":
                    json_body = None
                    content_type = "multipart/form-data"
                    post_params, file_params = get_multipart_params(parameter.schema, parsed_swagger.components)
                elif parameter.location == "body":
                    file_params = None
                    post_params = []
                    json_body = generate_request_body_from_schema(
                        parameter.schema,
                        parsed_swagger.components
                    )
                    if parameter.media_type == "application/x-www-form-urlencoded":
                        json_body = urlencode(json_body, doseq=True) if isinstance(json_body, dict) else ""
                        content_type = "application/x-www-form-urlencoded"
                    else:
                        json_body = json.dumps(json_body)
                        content_type = "application/json"
                else:
                    value = get_value(parameter, parsed_swagger.components) or "1"

                    if parameter.param_type == "array":
                        value = generate_request_body_from_schema(
                            parameter.schema,
                            parsed_swagger.components
                        )

                        # we do not support list in locations different from the body
                        # let's pop the first item of the list
                        if isinstance(value, list):
                            value = value[0] if value else "default"
                        value = item_to_text(value)

                    if parameter.location == "header":
                        # httpx only accepts ASCII text, but sends bytes as they are.
                        # surrogatepass: JSON allows lone surrogates (\ud800), which UTF-8 refuses.
                        headers[parameter.name.encode("utf-8", "surrogatepass")] = value.encode(
                            "utf-8", "surrogatepass"
                        )
                    elif parameter.location == "path":
                        final_path = final_path.replace(f"{{{parameter.name}}}", str(value))
                    elif parameter.location == "query":
                        get_params.append([parameter.name, value])
                    elif parameter.location == "formData":
                        content_type = "application/x-www-form-urlencoded"
                        if parameter.param_type == "file":
                            file_params = file_params or []
                            file_params.append([parameter.name, ("pix.gif", b"GIF89a", "image/gif")])
                        else:
                            post_params.append([parameter.name, value])

            request = Request(
                path=api_base_url + final_path,
                method=request.method,
                get_params=get_params,
                post_params=json_body or post_params,
                file_params=file_params,
                enctype="multipart/form-data" if file_params else content_type,
                headers=headers
            )
            results.append(request)

        return results
