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
from typing import Any, List, Optional, Tuple
from urllib.parse import urlunparse
import argparse
import sys

from wapitiCore.controller.exceptions import InvalidOptionValue
from wapitiCore.net import jsoncookie
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.classes import CrawlerConfiguration, FormCredential
from wapitiCore.parsers.html_parser import Html, HtmlForm, HtmlFormField, get_input_field_value
from wapitiCore.net import Request
from wapitiCore.net.auth import (async_fetch_login_page, async_try_form_login, authenticate_in_browser,
                                 authenticate_with_side_file, load_form_script, login_with_raw_data)
from wapitiCore.net.web import urlparse
from wapitiCore.main.log import escape_control_chars, logging, configure as configure_logging
from wapitiCore.parsers.commandline import (add_authentication_arguments, form_credential_from_args,
                                            http_credential_from_args, raw_credential_from_args,
                                            headers_from_args, url_without_credentials)


def args_to_crawlerconfiguration(arguments) -> CrawlerConfiguration:
    # Credentials in the URL become the HTTP credentials, the URL keeps only the host:
    # otherwise the cookies are saved under "user:password@host" and never sent back
    arguments.url = url_without_credentials(arguments.url, arguments)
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

    crawler_configuration.http_credential = http_credential_from_args(arguments)
    crawler_configuration.timeout = arguments.timeout
    crawler_configuration.secure = bool(arguments.check_ssl)

    headers = headers_from_args(arguments)
    if headers:
        crawler_configuration.headers = headers

    return crawler_configuration


# Fields the operator is not asked about: their value is the one of the page (a CSRF token for example)
SILENT_FIELD_TYPES = {"hidden", "submit", "image"}
# Only one button is pressed: when several share a name, the first one is kept
BUTTON_FIELD_TYPES = {"submit", "button_submit"}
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
        path = input(escape_control_chars(f"{field.name} (path of the file to send, empty to leave it out) : "))
        if not path:
            return None
        with open(path, "rb") as file_data:
            content = file_data.read()
        return os.path.basename(path), content, mimetypes.guess_type(path)[0] or "application/octet-stream"

    default = default_field_value(field)
    if field.tag_type == "checkbox":
        answer = input(escape_control_chars(f"{field.name} ({default}, n to leave the box unchecked) : "))
        return None if answer.strip().lower() == "n" else answer or default

    choices = ""
    if field.tag_type in ("radio", "select") and isinstance(field.value, list):
        choices = f" [{' | '.join(field.value)}]"
    prompt = f"{field.name}{choices} ({default}) : " if default else f"{field.name}{choices} : "
    ask = getpass if field.tag_type == "password" else input
    # Names, default values and choices come from the page: their control characters must not reach the terminal
    return ask(escape_control_chars(prompt)) or default


def form_to_request(form: HtmlForm, values: List[Tuple[HtmlFormField, Any]]) -> Request:
    """Build the request a browser would send for form filled with values (one per field: names can be shared)."""
    get_params, post_params, file_params = [], [], []
    for field, value in values:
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
        # The forms come from the page: their control characters must not reach the terminal
        print(f"{i}) {escape_control_chars(describe_form(form))}")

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
    print(f"url = {escape_control_chars(form.action)}")

    values = []
    button_names = set()
    for field in form.fields:
        if get_input_field_value(field) is None:
            continue

        if field.tag_type in BUTTON_FIELD_TYPES:
            if field.name in button_names:
                continue
            button_names.add(field.name)

        if field.tag_type in SILENT_FIELD_TYPES:
            value = default_field_value(field)
        else:
            value = ask_field_value(field)

        if value is not None:
            values.append((field, value))

    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        # Interactive tool, the operator picked the form: follow the login wherever it goes
        await crawler.async_send(form_to_request(form, values), follow_redirects=True, allow_offsite_redirects=True)
        return crawler.cookie_jar


def save_cookies(filename: str, server: str, cookie_jar: Optional[CookieJar]):
    """Replace the cookies of server in the JSON cookie file by the ones of cookie_jar."""
    cookies = list(cookie_jar) if cookie_jar is not None else []
    json_cookie = jsoncookie.JsonCookie()
    json_cookie.load(filename)
    json_cookie.delete(server)
    json_cookie.addcookies(cookies)
    json_cookie.dump()

    # Names only: the values are session secrets, they have no place on the terminal
    names = sorted({cookie.name for cookie in cookies})
    if names:
        # The bytes of a name which are not UTF-8 can't be printed as they are
        text = ", ".join(names).encode("utf-8", "backslashreplace").decode("utf-8")
        print(escape_control_chars(f"Cookies saved in {filename}: {text}"))
    else:
        logging.warning("No cookie was received, %s holds no cookie for %s", filename, server)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Wapiti-getcookie: An utility to grab cookies from a webpage")

    parser.add_argument(
        '-u', '--url',
        help='First page to fetch for cookies, also the login page when --form-url is not given',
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

    add_authentication_arguments(parser)

    parser.add_argument(
        "--headless",
        dest="headless",
        default="no",
        help="Use a Firefox headless crawler for browsing (slower)",
        choices=["no", "hidden", "visible"]
    )

    parser.add_argument(
        "-t", "--timeout",
        type=float, default=10.0,
        help="Set timeout for requests",
        metavar="SECONDS"
    )

    parser.add_argument(
        "--verify-ssl",
        default=0,
        dest="check_ssl",
        help="Set SSL check (default is no check)",
        type=int,
        choices=[0, 1]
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
    return parser


async def fetch_page(crawler_configuration: CrawlerConfiguration, url: str, headless: str) -> Tuple[str, str]:
    """Fetch the page at url, keeping its cookies in crawler_configuration. Exits if it cannot be fetched."""
    page_source, page_url = await async_fetch_login_page(crawler_configuration, url, headless)
    if page_source is None:
        logging.error("Unable to fetch %s, no cookie was saved", url)
        sys.exit(1)
    return page_source, page_url or url


async def login_with_form_credential(
        crawler_configuration: CrawlerConfiguration,
        form_credential: FormCredential,
        headless: str,
):
    """Find the login form, send the credentials and tell the operator how it went."""
    is_logged_in, _, disconnect_urls = await async_try_form_login(crawler_configuration, form_credential, headless)
    if not is_logged_in:
        logging.warning("[!] The login could not be confirmed, the cookies received are saved anyway")

    if disconnect_urls:
        # wapiti excludes them by itself after a form login, a scan using the cookie file must be told
        print("Logout URLs found, exclude them from the scan with -x so the session is kept:")
        for url in disconnect_urls:
            print(f"    {escape_control_chars(url)}")


async def getcookie_main(arguments):
    args = build_parser().parse_args(arguments)
    configure_logging([{"sink": sys.stdout, "level": "INFO", "colorize": sys.stdout.isatty()}])

    # Same leniency as wapiti: a URL without a path is given the root path
    if not urlparse(args.url).path:
        args.url += "/"
    args.url = url_without_credentials(args.url, args)
    parts = urlparse(args.url)
    if not parts.scheme or not parts.netloc:
        logging.error("Invalid base URL was specified, please give a complete URL with protocol scheme.")
        sys.exit(2)

    try:
        crawler_configuration = args_to_crawlerconfiguration(args)
        form_credential = form_credential_from_args(args, default_url=args.url)
        raw_credential = raw_credential_from_args(args, default_url=args.url)
    except InvalidOptionValue as exception:
        logging.error(exception)
        sys.exit(2)

    # Same order as wapiti: the side file first, then one of the login form options
    if "side_file" in args:
        if await authenticate_with_side_file(crawler_configuration, args.side_file, args.headless) is None:
            logging.error("The login with the side file failed, no cookie was saved")
            sys.exit(1)

    if "browser_login" in args:
        login_url = args.browser_login or args.url
        parts_login = urlparse(login_url)
        if parts_login.scheme not in ("http", "https") or not parts_login.netloc:
            logging.error("Invalid URL given to --browser-login, please give a complete URL with protocol scheme.")
            sys.exit(2)
        if await authenticate_in_browser(crawler_configuration, login_url, args.url) is None:
            logging.error("The login in the browser failed, no cookie was saved")
            sys.exit(1)

    if "form_script" in args:
        await load_form_script(args.form_script, crawler_configuration, form_credential, args.headless)
    elif raw_credential:
        # The login page may set cookies the login request needs
        await fetch_page(crawler_configuration, args.url, args.headless)
        await login_with_raw_data(crawler_configuration, raw_credential)
    elif form_credential:
        await login_with_form_credential(crawler_configuration, form_credential, args.headless)
    elif "side_file" not in args and "browser_login" not in args:
        # No login option given, let the operator fill a form of the page
        page_source, page_url = await fetch_page(crawler_configuration, args.url, args.headless)
        try:
            cookie_jar = await interactive_login(crawler_configuration, page_source, page_url)
        except (EOFError, KeyboardInterrupt):
            logging.error(
                "\nNo answer was given, the form was not sent and no cookie was saved. "
                "Use --form-data or --form-user/--form-password to log in without interaction."
            )
            sys.exit(1)

        if cookie_jar is not None:
            crawler_configuration.cookies = cookie_jar

    # Every login step starts from the cookies of the previous ones, the last jar holds them all
    save_cookies(args.cookie, parts.netloc, crawler_configuration.cookies)


def getcookie_asyncio_wrapper():
    asyncio.run(getcookie_main(sys.argv[1:]))
