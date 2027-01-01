#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2023-2026 Nicolas SURRIBAS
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
import sys
import json
import select
from http.cookiejar import CookieJar
from typing import Tuple, List, Dict, Optional
import asyncio
from urllib.parse import urljoin
import importlib.util

from httpx import RequestError
from tld import get_fld
from tld.exceptions import TldDomainNotFound
# pylint: disable=protected-access
from playwright._impl._errors import TargetClosedError
from playwright.async_api import async_playwright, Error as PlaywrightError

from wapitiCore.net import Request, Response
from wapitiCore.parsers.html_parser import Html
from wapitiCore.main.log import logging, log_blue, log_green, log_orange
from wapitiCore.net.classes import CrawlerConfiguration, FormCredential, RawCredential
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.cookies import headless_cookies_to_cookiejar
from wapitiCore.net.scope import Scope
from wapitiCore.net.web import parse_urlencoded_body, urlparse

if sys.platform == "win32":
    import msvcrt

DEFAULT_PORTS = {"http": 80, "https": 443}
# How often the browser opened by --browser-login is checked, in seconds
BROWSER_LOGIN_POLL_INTERVAL = 0.5


def _host_and_port(url: str) -> Tuple[Optional[str], Optional[int]]:
    parts = urlparse(url)
    return parts.hostname, parts.port or DEFAULT_PORTS.get(parts.scheme)


def _registrable_domain(url: str) -> Optional[str]:
    try:
        return get_fld(url)
    except TldDomainNotFound:
        # IP address, localhost, internal name...
        return None


def is_login_destination_allowed(login_url: str, page_url: str, scope: Optional[Scope] = None) -> bool:
    """Tell whether credentials may be submitted to login_url, given the URL of the page holding the form.

    The page content is untrusted (HTML injection, compromised target...) and chooses the form action, so
    credentials only go to the host and port serving the login page, another host of its registrable domain
    (www.example.com -> accounts.example.com) or a URL within the scan scope. Anything else is refused.
    """
    login_host, login_port = _host_and_port(login_url)
    if not login_host:
        return False

    if (login_host, login_port) == _host_and_port(page_url):
        return True

    login_domain = _registrable_domain(login_url)
    if login_domain and login_domain == _registrable_domain(page_url):
        return True

    return scope is not None and scope.check(login_url)


async def check_http_auth(crawler_configuration: CrawlerConfiguration) -> bool:
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_get(crawler_configuration.base_request)

        # Credentials taken from the base URL itself must not abort a scan that
        # used to run: only a 401 says they were refused, a 403/404 base URL
        # is the target answering as it always did
        credential = crawler_configuration.http_credential
        failure_statuses = (401,) if credential is not None and credential.from_url else (401, 403, 404)
        if response.status in failure_statuses:
            return False
        return True


def _create_login_request(
        login_form: Request, username, username_field_idx, password, password_field_idx
) -> Tuple[Request, Dict]:
    form = {}
    post_params = login_form.post_params
    get_params = login_form.get_params

    if login_form.method == "POST":
        post_params[username_field_idx][1] = username
        post_params[password_field_idx][1] = password
        form["login_field"] = post_params[username_field_idx][0]
        form["password_field"] = post_params[password_field_idx][0]
    else:
        get_params[username_field_idx][1] = username
        get_params[password_field_idx][1] = password
        form["login_field"] = get_params[username_field_idx][0]
        form["password_field"] = get_params[password_field_idx][0]

    login_request = Request(
        path=login_form.url,
        method=login_form.method,
        post_params=post_params,
        get_params=get_params,
        referer=login_form.referer,
        link_depth=login_form.link_depth,
        enctype=login_form.enctype if login_form.is_multipart else ""
    )

    return login_request, form


async def async_fetch_login_page(
        crawler_configuration: CrawlerConfiguration,
        url: str,
        headless_mode: str = "no",
) -> Tuple[Optional[str], Optional[str]]:
    """
    Fetch the login page at url, keeping the cookies set along the way.
    Returns the page source and the URL it was finally served from (after redirects), or (None, None) on error.
    """
    # Step 1: Fetch the login page and try to extract the login form, keep cookies too
    if headless_mode != "no":
        proxy_settings = None
        if crawler_configuration.proxy:
            proxy_settings = {"server": crawler_configuration.proxy}

        try:
            async with async_playwright() as p:
                browser = await p.firefox.launch(
                    headless=headless_mode == "hidden",
                    proxy=proxy_settings,
                    firefox_user_prefs={
                        "network.proxy.allow_hijacking_localhost": True,
                        "devtools.jsonview.enabled": False,
                    }
                )
                context = await browser.new_context(
                    ignore_https_errors=True,
                    http_credentials=crawler_configuration.browser_http_credentials(),
                )
                page = await context.new_page()

                try:
                    await page.goto(
                        url,
                        timeout=crawler_configuration.timeout * 1000,
                        wait_until="domcontentloaded"
                    )
                    await page.wait_for_timeout(100)
                    page_source = await page.content()
                    page_url = page.url
                    if urlparse(page_url).hostname != urlparse(url).hostname:
                        # The browser does not give the hops in between
                        log_orange("[!] The login page redirected to another host: {} -> {}", url, page_url)
                    crawler_configuration.cookies = headless_cookies_to_cookiejar(await context.cookies())
                    return page_source, page_url
                finally:
                    await browser.close()

        except (PlaywrightError, asyncio.TimeoutError) as exception:
            if isinstance(exception, TargetClosedError):
                return None, None

            logging.error("[!] %s with URL %s", type(exception).__name__, url)
            return None, None
    else:
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            try:
                # URL given by the operator, it may legitimately redirect to an identity provider
                response: Response = await crawler.async_get(
                    Request(url),
                    follow_redirects=True,
                    allow_offsite_redirects=True,
                )
                crawler_configuration.cookies = crawler.cookie_jar
                chain = [str(hop.url) for hop in response.history] + [response.url]
                # Any host met on the way counts, even if the chain comes back to the first one
                if any(urlparse(hop).hostname != urlparse(url).hostname for hop in chain):
                    log_orange("[!] The login page redirected to another host: {}", " -> ".join(chain))
                return response.content, response.url
            except ConnectionError:
                logging.error("[!] Connection error with URL %s", url)
                return None, None
            except RequestError as exception:
                logging.error(
                    "[!] %s with URL %s", type(exception).__name__, url
                )
                return None, None


async def async_submit_login_form(
        page_source: str,
        crawler_configuration: CrawlerConfiguration,
        form_credential: FormCredential,
        page_url: Optional[str] = None,
        scope: Optional[Scope] = None,
) -> Tuple[bool, dict, List[str]]:
    """Find the login form in page_source and submit the credentials to it.

    page_url is the URL the page was actually served from (defaults to the one given by the user) and
    scope the scan scope: both decide where the credentials may be sent, see is_login_destination_allowed.
    """
    disconnect_urls = []
    page_url = page_url or form_credential.url
    page = Html(page_source, page_url)

    login_form, username_field_idx, password_field_idx = page.find_login_form()
    if login_form and not is_login_destination_allowed(login_form.url, page_url, scope):
        logging.error(
            "[!] Login failed : the login form submits to %s, outside of the login page host and the scan scope. "
            "Refusing to send the credentials there.",
            urlparse(login_form.url).netloc
        )
        return False, {}, []

    if login_form:
        if urlparse(login_form.url).hostname != urlparse(form_credential.url).hostname:
            # Legitimate with an external identity provider, but the operator must know where the credentials go
            log_orange(
                "[!] The credentials are submitted to {}, which is not the host of the login URL {}",
                login_form.url,
                form_credential.url,
            )

        if urlparse(page_url).scheme == "https" and urlparse(login_form.url).scheme == "http":
            # The colored log helpers format with str.format, hence the {} placeholders
            log_orange("[!] The login form submits the credentials over plain HTTP to {}", login_form.url)

        # Step 2: submit the login form, keep new cookies
        login_request, form = _create_login_request(
            login_form,
            form_credential.username,
            username_field_idx,
            form_credential.password,
            password_field_idx,
        )
        # Shown in the reports: where the credentials really went. The query string of a GET form is replaced
        # by its fields, whose values in login_form are the defaults of the page, not the ones sent.
        receivers = [login_form.url if login_form.method == "POST" else login_form.path]

        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            login_response = await crawler.async_send(
                login_request,
                follow_redirects=True
            )

            # A 307 or 308 redirect sends the request again with its body, so the credentials too
            hops = login_response.history + [login_response]
            for hop, next_hop in zip(hops, hops[1:]):
                if hop.status in (307, 308):
                    receivers.append(next_hop.url)
            if len(receivers) > 1:
                log_orange("[!] The login request was redirected with its body: {}", " -> ".join(receivers))
            form["submitted_to"] = " -> ".join(receivers)

            html = Html(login_response.content, login_response.url)

            # ensure logged in
            is_logged_in = html.is_logged_in()
            if is_logged_in:
                log_green("[*] Login success")
                disconnect_urls = html.extract_disconnect_urls()
            else:
                log_orange("[!] Login failed : Credentials might be invalid")

            # In every case keep the cookies
            crawler_configuration.cookies = crawler.cookie_jar
            return is_logged_in, form, disconnect_urls

    logging.warning("[!] Login failed : No login form detected")
    return False, {}, []


async def async_try_form_login(
        crawler_configuration: CrawlerConfiguration,
        form_credential: FormCredential,
        headless_mode: str = "no",
        scope: Optional[Scope] = None,
) -> Tuple[bool, dict, List[str]]:
    """
    Try to authenticate with the provided url and credentials.
    Returns if the authentication has been successful, the used form variables and the disconnect urls.
    """
    page_source, page_url = await async_fetch_login_page(crawler_configuration, form_credential.url, headless_mode)
    if not page_source:
        return False, {}, []

    return await async_submit_login_form(page_source, crawler_configuration, form_credential, page_url, scope)


async def login_with_raw_data(crawler_configuration: CrawlerConfiguration, raw_credential: RawCredential):
    """Performs authentication by directly sending POST request with raw data.

    The body of a multipart request can't be given as it is sent: its fields are given urlencoded, so that a value may
    hold a '&'.
    """
    data = raw_credential.data
    media_type = (raw_credential.enctype or "").partition(";")[0]
    if "multipart" in media_type.lower():
        data = parse_urlencoded_body(data)

    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        login_request = Request(
            raw_credential.url,
            post_params=data,
            enctype=raw_credential.enctype,
        )
        await crawler.async_send(
            login_request,
            follow_redirects=True
        )
        crawler_configuration.cookies = crawler.cookie_jar


async def load_form_script(
        filepath: str,
        crawler_configuration: CrawlerConfiguration,
        form_credential: Optional[FormCredential] = None,
        headless: str = "no"
):
    """Load the Python script at filepath and call the run function in it with several parameters"""
    spec = importlib.util.spec_from_file_location("plugin", filepath)

    try:
        module = importlib.util.module_from_spec(spec)
    except (FileNotFoundError, AttributeError):
        logging.error("Unable to load auth script '%s'. Check path, access rights or syntax.", filepath)
        sys.exit(1)

    spec.loader.exec_module(module)
    # We expect the auth script to set cookies on the crawler_configuration object, but everything can be done here
    try:
        await module.run(crawler_configuration, form_credential, headless)
    except AttributeError:
        logging.error("run() method seems to be missing in your auth script")
        sys.exit(1)
    except TypeError as exception:
        raise RuntimeError("The provided auth script seems to have some syntax issues") from exception

def _get_selector(target: str) -> str:
    if target.startswith("id="):
        return f"#{target.split('=', 1)[1]}"
    if target.startswith("css="):
        return target.split('=', 1)[1]
    if target.startswith("xpath="):
        return target.split('=', 1)[1]
    return target


async def authenticate_with_side_file(
        crawler_configuration: CrawlerConfiguration,
        side_file_path: str,
        headless_value: str
) -> Optional[CookieJar]:
    """
    Authenticate using a .side file.
    """
    # Load and parse the .side file
    try:
        # Attempt to open the file
        with open(side_file_path, 'r', encoding='utf-8') as file:
            # Load JSON data from the file
            try:
                side_data = json.load(file)
            except json.JSONDecodeError:
                logging.error("The file content is not valid JSON.")
                sys.exit(1)


    except (FileNotFoundError, AttributeError):
        logging.error("Unable to load auth script '%s'. Check path, access rights or syntax.", side_file_path)
        sys.exit(1)


    url = side_data['url']
    login_test = side_data['tests'][0]  # Assuming the first test is the login test

    proxy_settings = None
    if crawler_configuration.proxy:
        proxy_settings = {"server": crawler_configuration.proxy}

    try:
        async with async_playwright() as p:
            browser = await p.firefox.launch(
                headless=headless_value in ["hidden", "no"],
                proxy=proxy_settings,
                firefox_user_prefs={
                    "network.proxy.allow_hijacking_localhost": True,
                    "devtools.jsonview.enabled": False,
                }
            )
            context = await browser.new_context(
                ignore_https_errors=True,
                http_credentials=crawler_configuration.browser_http_credentials(),
            )
            page = await context.new_page()

            try:
                for command in login_test['commands']:
                    await asyncio.sleep(3)
                    cmd = command['command']
                    target = command['target']
                    value = command.get('value', '')

                    if cmd == "open":
                        await page.goto(urljoin(url, target))

                    elif cmd == "type":
                        selector = _get_selector(target)
                        await page.fill(selector, value)

                    elif cmd == "click":
                        selector = _get_selector(target)
                        await page.click(selector)

                await page.wait_for_timeout(100)
                crawler_configuration.cookies = headless_cookies_to_cookiejar(await context.cookies())

                return crawler_configuration.cookies
            finally:
                await browser.close()

    except (PlaywrightError, asyncio.TimeoutError) as exception:
        if isinstance(exception, TargetClosedError):
            return None

        logging.error("[!] %s with URL %s", type(exception).__name__, url)
        return None


def _enter_pressed() -> bool:
    """Tell, without blocking, whether the operator pressed Enter in the terminal since the last call."""
    if sys.stdin is None or not sys.stdin.isatty():
        return False

    if sys.platform == "win32":
        while msvcrt.kbhit():
            if msvcrt.getwch() in ("\r", "\n"):
                return True
        return False

    # The terminal is in canonical mode: stdin only becomes readable once a whole line was typed
    readable, _, _ = select.select([sys.stdin], [], [], 0)
    if readable:
        sys.stdin.readline()
        return True
    return False


def _has_cookie_for(cookie_jar: CookieJar, url: str) -> bool:
    hostname = (urlparse(url).hostname or "").lower()
    for cookie in cookie_jar:
        domain = cookie.domain.lstrip(".").lower()
        if hostname == domain or hostname.endswith("." + domain):
            return True
    return False


async def _wait_for_browser_login(browser, context) -> List[Dict]:
    """Wait until the operator closes every window of the browser or presses Enter, return the cookies then."""
    cookies = []
    while browser.is_connected():
        try:
            # Read at each turn so the cookies are kept even if the operator quits Firefox instead of closing it
            cookies = await context.cookies()
        except PlaywrightError:
            break

        if not context.pages or _enter_pressed():
            break

        await asyncio.sleep(BROWSER_LOGIN_POLL_INTERVAL)
    return cookies


async def authenticate_in_browser(
        crawler_configuration: CrawlerConfiguration,
        login_url: str,
        target_url: str,
) -> Optional[CookieJar]:
    """
    Open a visible browser window on login_url and let the operator log in by hand (SSO, captcha, 2FA...).
    The cookies the browser holds when the operator is done are returned and set in crawler_configuration.
    """
    proxy_settings = None
    if crawler_configuration.proxy:
        proxy_settings = {"server": crawler_configuration.proxy}

    try:
        async with async_playwright() as p:
            browser = await p.firefox.launch(
                headless=False,
                proxy=proxy_settings,
                firefox_user_prefs={
                    "network.proxy.allow_hijacking_localhost": True,
                    "devtools.jsonview.enabled": False,
                }
            )
            try:
                context = await browser.new_context(
                    ignore_https_errors=True,
                    http_credentials=crawler_configuration.browser_http_credentials(),
                )
                page = await context.new_page()
                try:
                    await page.goto(
                        login_url,
                        timeout=crawler_configuration.timeout * 1000,
                        wait_until="domcontentloaded"
                    )
                except (PlaywrightError, asyncio.TimeoutError) as exception:
                    # The window stays open, the operator may reload the page or browse to the login page
                    log_orange("[!] {} while loading {}", type(exception).__name__, login_url)

                log_blue(
                    "Log in using the browser window, then close the window or press Enter here "
                    "to continue with the cookies of the browser."
                )
                headless_cookies = await _wait_for_browser_login(browser, context)
            finally:
                if browser.is_connected():
                    await browser.close()

    except PlaywrightError as exception:
        logging.error("[!] Unable to open the browser: %s", str(exception).strip().splitlines()[0])
        logging.error(
            "[!] --browser-login needs a graphical display and the Firefox browser of Playwright "
            "(install it with wapiti-install-headless-browser)"
        )
        return None

    if not headless_cookies:
        logging.error("[!] The browser holds no cookie, the login did not work or the browser was quit too early")
        return None

    cookie_jar = headless_cookies_to_cookiejar(headless_cookies)
    if not _has_cookie_for(cookie_jar, target_url):
        log_orange(
            "[!] No cookie was set for {}. If the application keeps its session in the local storage of the "
            "browser, pass the token with --jwt or -H instead",
            urlparse(target_url).hostname,
        )

    crawler_configuration.cookies = cookie_jar
    return cookie_jar
