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
import re

from wapitiCore.net.web import Request


def _ansi_c_quote(match: re.Match) -> str:
    """Close the double quotes, write the characters as $'\\x0a', open the double quotes again."""
    return '"$\'' + "".join(f"\\x{byte:02x}" for byte in match.group().encode()) + '\'"'


def shell_escape(string: str) -> str:
    """Escape a string to put it between double quotes in a bash command, interactive or not."""
    string = string.replace('\\', '\\\\')
    string = string.replace('"', '\\"')
    string = string.replace('$', '\\$')
    string = string.replace('`', '\\`')
    # Between double quotes \! keeps its backslash, and a ! alone is replaced from the history
    string = string.replace('!', '"\'!\'"')
    # An interactive bash also replaces a line starting with ^ from the history, even inside quotes,
    # and a terminal may act on the other control characters when the command is pasted
    string = re.sub(r"[\x00-\x1f\x7f-\x9f]+", _ansi_c_quote, string)
    return string


def _target_url(request: Request) -> str:
    """URL of the request with the path and the query string as they are sent."""
    if not request.netloc:
        return request.url
    return f"{request.scheme}://{request.netloc}{request.target.decode()}"


def http_repr(request: Request, left_margin: str = "    ") -> str:
    """Describe the request as it is sent: request line, headers and body."""
    http_string = f"{left_margin}{request.method} {request.target.decode()} HTTP/1.1\n"

    headers_to_display = request.sent_headers if request.sent_headers is not None else request.headers
    content_type = ""

    if headers_to_display:
        for header_name, header_value in headers_to_display.items():
            http_string += f"{left_margin}{header_name}: {header_value}\n"
        content_type = headers_to_display.get("content-type", "")

    if request.is_multipart:
        # The delimiter is the one of the Content-Type header that was sent, if we know it
        match = re.search(r"boundary=\"?([^\s;\"]+)", content_type)
        if match:
            delimiter = f"--{match.group(1)}"
        else:
            delimiter = "------------------------boundarystring"
            http_string += f"{left_margin}Content-Type: multipart/form-data; boundary={delimiter}\n"

        http_string += "\n"
        for field_name, field_value in request.post_params:
            http_string += (
                f"{left_margin}{delimiter}\n{left_margin}Content-Disposition: form-data; "
                f'name="{field_name}"\n\n{left_margin}{field_value}\n'
            )
        for field_name, field_value in request.file_params:
            http_string += (
                f"{left_margin}{delimiter}\n{left_margin}Content-Disposition: form-data; "
                f'name="{field_name}"; filename="{field_value[0]}"\n'
            )
            if len(field_value) > 2 and field_value[2]:
                http_string += f"{left_margin}Content-Type: {field_value[2]}\n"
            http_string += (
                f"\n{left_margin}" +
                (field_value[1].decode(errors="replace").replace("\n", "\n" + left_margin).strip()) +
                "\n"
            )
        http_string += f"{left_margin}{delimiter}--\n"
    elif request.post_params:
        if not content_type:
            if "urlencoded" in request.enctype:
                content_type = "application/x-www-form-urlencoded"
            else:
                content_type = request.enctype
            http_string += f"{left_margin}Content-Type: {content_type}\n"

        if "urlencoded" in request.enctype:
            http_string += f"\n{left_margin}{request.encoded_data}"
        else:
            http_string += "\n" + left_margin + request.encoded_data.replace("\n", "\n" + left_margin).strip()

    return http_string.rstrip()


def _curl_method_option(request: Request) -> str:
    """Option giving the method of the request, empty if curl uses that method by itself."""
    has_body = bool(request.post_params or request.file_params)
    if request.method == "HEAD" and not has_body:
        # With -X HEAD, curl would wait for a body
        return " --head"
    option = ""
    if not has_body and request.method in ("POST", "PUT", "PATCH"):
        # Sent with an empty body
        has_body = True
        option = ' -d ""'
    if request.method != ("POST" if has_body else "GET"):
        option = f' -X "{shell_escape(request.method)}"{option}'
    return option


def curl_repr(request: Request) -> str:
    """Give a curl command sending the same request line and the same body."""
    curl_string = f'curl "{shell_escape(_target_url(request))}"'
    if re.search(rb"/(\.|%2e){1,2}(/|$)", request.target.split(b"?", 1)[0], re.IGNORECASE):
        # curl would resolve the dot segments, encoded or not
        curl_string += " --path-as-is"
    if re.search(rb"[\[\]{}]", request.target):
        # curl would expand {a,b} and [1-3] into several requests
        curl_string += " --globoff"
    curl_string += _curl_method_option(request)

    if request.referer:
        curl_string += f' -e "{shell_escape(request.referer)}"'

    if request.is_multipart:
        # POST with multipart
        for field_name, field_value in request.post_params:
            # -F would read a value starting with @ or < from a file, and take ;type= as an option
            curl_string += f' --form-string "{shell_escape(f'{field_name}={field_value}')}"'
        for field_name, field_value in request.file_params:
            # curl has no escape for a = in the name: what follows it would be read as the path of a local file
            curl_name = field_name.replace("=", "%3D")
            # Without the quotes, a ; or a , in the file name would start another option
            filename = field_value[0].replace("\\", "\\\\").replace('"', '\\"')
            curl_upload_kv = f'{curl_name}=@your_local_file;filename="{filename}"'
            curl_string += f' -F "{shell_escape(curl_upload_kv)}"'
    elif request.post_params:
        # POST either urlencoded
        if "urlencoded" in request.enctype:
            # -d would read a body starting with @ from a file
            option = "--data-raw" if request.encoded_data.startswith("@") else "-d"
            curl_string += f' {option} "{shell_escape(request.encoded_data)}"'
        else:
            # Or raw blob: -d would remove the line breaks of the file
            curl_string += f' -H "Content-Type: {shell_escape(request.enctype)}" --data-binary @payload_file'

    return curl_string
