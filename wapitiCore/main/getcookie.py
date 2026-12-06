#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2006-2023 Nicolas Surribas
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
import asyncio
from getpass import getpass
from http.cookiejar import CookieJar
import mimetypes
import os
from typing import Any, Dict, List, Optional
from urllib.parse import urlunparse
import argparse
import sys

from wapitiCore.controller.exceptions import InvalidOptionValue
from wapitiCore.net import jsoncookie
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential, RawCredential
from wapitiCore.parsers.html_parser import Html, HtmlForm, HtmlFormField, get_input_field_value
from wapitiCore.net import Request
from wapitiCore.net.auth import login_with_raw_data, async_fetch_login_page
from wapitiCore.net.web import urlparse
from wapitiCore.main.log import logging


def args_to_crawlerconfiguration(arguments) -> CrawlerConfiguration:
    parts = urlparse(arguments.url)
    base_url = urlunparse((parts.scheme, parts.netloc, parts.path, '', '', ''))
    crawler_configuration = CrawlerConfiguration(Request(base_url))

    if arguments.proxy:
        proxy_parts = urlparse(arguments.proxy)
        if proxy_parts.scheme and proxy_parts.netloc:
            if proxy_parts.scheme.lower() in ("http", "https", "socks", "socks5"):
                crawler_configuration.proxy = arguments.proxy

    if arguments.tor:
        crawler_configuration.proxy = "socks5://127.0.0.1:9050/"

    if "user_agent" in arguments:
        crawler_configuration.user_agent = arguments.user_agent

    if "http_credentials" in arguments:
            # This option is deprecated, but we still support it
            # Should be removed in the future
        if "%" in arguments.http_credentials:
            username, password = arguments.http_credentials.split("%", 1)
            crawler_configuration.http_credential = HttpCredential(username, password, arguments.auth_method)
        else:
            raise InvalidOptionValue("-a", arguments.http_credentials)
    elif "http_user" in arguments and "http_password" in arguments:
        crawler_configuration.http_credential = HttpCredential(arguments.http_user, arguments.http_password,
                                                               arguments.auth_method)

    if ("http_user" in arguments and "http_password" not in arguments) or \
       ("http_user" not in arguments and "http_password" in arguments):
        raise InvalidOptionValue("--auth-user and --auth-password", "Both options are required when one is used")


    headers = {}
    for custom_header in arguments.headers:
        if ":" in custom_header:
            hdr_name, hdr_value = custom_header.split(":", 1)
            headers[hdr_name.strip()] = hdr_value.strip()

    if headers:
        crawler_configuration.headers = headers

    return crawler_configuration


# Fields the operator is not asked about: their value is the one of the page (a CSRF token for example)
SILENT_FIELD_TYPES = {"hidden", "submit", "image"}
# Fields whose value only comes from the page or the operator: no made-up value is ever proposed
TYPED_FIELD_TYPES = {
    "text", "password", "email", "search", "tel", "url", "number", "textarea",
    "date", "datetime", "datetime-local", "month", "time", "week",
}


def default_field_value(field: HtmlFormField) -> Any:
    """The value a browser would send for field if the operator does not change it."""
    if isinstance(field.value, str) and field.value:
        return field.value
    if field.tag_type in TYPED_FIELD_TYPES or field.tag_type == "hidden":
        return ""
    # Radio buttons, select lists, checkboxes, submit buttons: the same choice as the crawler
    return get_input_field_value(field)


def describe_form(form: HtmlForm) -> str:
    names = ", ".join(field.name for field in form.fields if get_input_field_value(field) is not None)
    return f"{form.method} {form.action} ({names})"


def ask_field_value(field: HtmlFormField) -> Any:
    """Ask the operator for the value of field, returns None to leave the field out."""
    if field.tag_type == "file":
        path = input(f"{field.name} (path of the file to send, empty to leave it out) : ")
        if not path:
            return None
        with open(path, "rb") as file_data:
            content = file_data.read()
        return os.path.basename(path), content, mimetypes.guess_type(path)[0] or "application/octet-stream"

    default = default_field_value(field)
    choices = ""
    if field.tag_type in ("radio", "select") and isinstance(field.value, list):
        choices = f" [{' | '.join(field.value)}]"
    prompt = f"{field.name}{choices} ({default}) : " if default else f"{field.name}{choices} : "
    ask = getpass if field.tag_type == "password" else input
    return ask(prompt) or default


def form_to_request(form: HtmlForm, values: Dict[str, Any]) -> Request:
    """Build the request a browser would send for form filled with values (field name to value)."""
    get_params, post_params, file_params = [], [], []
    for field in form.fields:
        if field.name not in values:
            continue

        value = values[field.name]
        if field.tag_type == "file" and form.method == "POST" and "multipart" in form.enctype:
            file_params.append([field.name, value])
            continue

        if field.tag_type == "file":
            # Without multipart a browser only sends the name of the file
            value = value[0]

        if form.method == "GET":
            get_params.append([field.name, value])
        else:
            post_params.append([field.name, value])

    enctype = ""
    if form.method == "POST":
        # Browsers only know multipart and urlencoded (plus text/plain), anything else is sent urlencoded
        enctype = "multipart/form-data" if "multipart" in form.enctype else "application/x-www-form-urlencoded"

    return Request(
        form.action,
        method=form.method,
        get_params=get_params,
        post_params=post_params,
        file_params=file_params,
        enctype=enctype,
        referer=form.url,
    )


async def interactive_login(
        crawler_configuration: CrawlerConfiguration,
        page_source: str,
        page_url: str,
) -> Optional[CookieJar]:
    """Let the operator pick a form in the page at page_url and fill it, then send it.

    Returns the cookies held after the submission, or None if no form was sent.
    """
    # A form without any field that sends a value (a lone JS button) cannot log anyone in
    forms = [
        form for form in Html(page_source, page_url).iter_forms()
        if any(get_input_field_value(field) is not None for field in form.fields)
    ]

    if not forms:
        logging.warning("No form found on %s, only the cookies set by the page are saved", page_url)
        return None

    print('')
    print("Choose the form you want to use or enter 'q' to leave :")
    for i, form in enumerate(forms):
        print(f"{i}) {describe_form(form)}")

    print('')
    while True:
        choice = input("Enter a number : ")
        if choice.isdigit() and len(forms) > int(choice) >= 0:
            form = forms[int(choice)]
            break
        if choice == 'q':
            return None

    print('')
    print("Please enter values for the following form (empty answer keeps the value in brackets): ")
    print(f"url = {form.action}")

    values = {}
    for field in form.fields:
        if get_input_field_value(field) is None or field.name in values:
            continue

        if field.tag_type in SILENT_FIELD_TYPES:
            value = default_field_value(field)
        else:
            value = ask_field_value(field)

        if value is not None:
            values[field.name] = value

    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        # Interactive tool, the operator picked the form: follow the login wherever it goes
        await crawler.async_send(form_to_request(form, values), follow_redirects=True, allow_offsite_redirects=True)
        return crawler.cookie_jar


def save_cookies(filename: str, server: str, cookie_jars: List[CookieJar]):
    """Replace the cookies of server in the JSON cookie file by the ones of cookie_jars."""
    json_cookie = jsoncookie.JsonCookie()
    json_cookie.load(filename)
    json_cookie.delete(server)
    for cookie_jar in cookie_jars:
        json_cookie.addcookies(cookie_jar)
    json_cookie.dump()

    # Names only: the values are session secrets, they have no place on the terminal
    names = sorted({cookie.name for cookie_jar in cookie_jars for cookie in cookie_jar})
    if names:
        print(f"Cookies saved in {filename}: {', '.join(names)}")
    else:
        logging.warning("No cookie was received, %s holds no cookie for %s", filename, server)


async def getcookie_main(arguments):
    parser = argparse.ArgumentParser(description="Wapiti-getcookie: An utility to grab cookies from a webpage")

    parser.add_argument(
        '-u', '--url',
        help='First page to fetch for cookies',
        required=True
    )

    parser.add_argument(
        '-c', '--cookie',
        help='Cookie file in Wapiti JSON format where cookies will be stored',
        required=True
    )

    parser.add_argument(
        '-p', '--proxy',
        help='Address of the proxy server to use'
    )

    parser.add_argument(
        "--tor",
        action="store_true",
        help="Use Tor listener (127.0.0.1:9050)",
    )

    # This option is deprecated
    # Should be removed in a future version
    parser.add_argument(
        "-a", "--auth-cred",
        dest="http_credentials",
        action="store",
        default=argparse.SUPPRESS,
        help="(DEPRECATED) Set HTTP authentication credentials",
        metavar="CREDENTIALS",
    )

    parser.add_argument(
        "--auth-user",
        dest="http_user",
        action="store",
        default=argparse.SUPPRESS,
        help="Set HTTP authentication credentials",
        metavar="USERNAME",
    )

    parser.add_argument(
        "--auth-password",
        dest="http_password",
        action="store",
        default=argparse.SUPPRESS,
        help="Set HTTP authentication credentials",
        metavar="PASSWORD",
    )

    parser.add_argument(
        "--auth-method",
        default="basic",
        help="Set the authentication type to use",
        choices=["basic", "digest", "ntlm"]
    )

    parser.add_argument(
        "--form-data",
        dest="form_data",
        default=argparse.SUPPRESS,
        help="Set login form POST data",
        metavar="DATA"
    )

    parser.add_argument(
        "--form-enctype",
        dest="form_enctype",
        default="application/x-www-form-urlencoded",
        help="Set enctype to use to POST form data to form URL",
        metavar="DATA"
    )

    parser.add_argument(
        "--headless",
        dest="headless",
        default="no",
        help="Use a Firefox headless crawler for browsing (slower)",
        choices=["no", "hidden", "visible"]
    )

    parser.add_argument(
        "-A", "--user-agent",
        default=argparse.SUPPRESS,
        help="Set a custom user-agent to use for every requests",
        metavar="AGENT",
        dest="user_agent"
    )

    parser.add_argument(
        "-H", "--header",
        action="append",
        default=[],
        help="Set a custom header to use for every requests",
        metavar="HEADER",
        dest="headers"
    )

    args = parser.parse_args(arguments)

    # Same leniency as wapiti: a URL without a path is given the root path
    if not urlparse(args.url).path:
        args.url += "/"
    parts = urlparse(args.url)
    if not parts.scheme or not parts.netloc:
        logging.error("Invalid base URL was specified, please give a complete URL with protocol scheme.")
        sys.exit(2)

    server = parts.netloc
    try:
        crawler_configuration = args_to_crawlerconfiguration(args)
    except InvalidOptionValue as exception:
        logging.error(exception)
        sys.exit(2)

    page_source, page_url = await async_fetch_login_page(crawler_configuration, args.url, args.headless)
    if page_source is None:
        logging.error("Unable to fetch %s, no cookie was saved", args.url)
        sys.exit(1)

    cookie_jars = [crawler_configuration.cookies]

    if "form_data" in args:
        raw_credential = RawCredential(
            args.form_data,
            args.url,
            args.form_enctype
        )
        await login_with_raw_data(crawler_configuration, raw_credential)
        cookie_jars.append(crawler_configuration.cookies)
    else:
        # Not data specified, try interactive mode by fetching forms
        try:
            cookie_jar = await interactive_login(crawler_configuration, page_source, page_url or args.url)
        except (EOFError, KeyboardInterrupt):
            logging.error(
                "\nNo answer was given, the form was not sent and no cookie was saved. "
                "Use --form-data to log in without interaction."
            )
            sys.exit(1)

        if cookie_jar is not None:
            cookie_jars.append(cookie_jar)

    save_cookies(args.cookie, server, cookie_jars)


def getcookie_asyncio_wrapper():
    asyncio.run(getcookie_main(sys.argv[1:]))
