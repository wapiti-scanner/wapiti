#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2023 Nicolas SURRIBAS
# Copyright (C) 2023-2024 Cyberwatch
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
import argparse
import math
import os
from typing import Dict, Optional
from urllib.parse import unquote, urlparse, urlunparse

from wapitiCore import WAPITI_VERSION
from wapitiCore.controller.exceptions import InvalidOptionValue
from wapitiCore.mutation import DEFAULT_MAX_SAME_NAME
from wapitiCore.net.classes import FormCredential, HttpCredential, RawCredential
from wapitiCore.net.web import urlparse as web_urlparse
from wapitiCore.report import GENERATORS


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=f"Wapiti {WAPITI_VERSION}: Web application vulnerability scanner")

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "-u", "--url",
        help="The base URL used to define the scan scope (default scope is folder)",
        metavar="URL", dest="base_url",
        default="http://example.com/"
        # required=True
    )

    parser.add_argument(
        "--swagger",
        help="Swagger file URI (path or URL) to target API endpoints",
        metavar="URI", dest="swagger_uri",
        default=None
    )

    parser.add_argument(
        "--data",
        help="Urlencoded data to send with the base URL if it is a POST request",
        metavar="data", dest="data",
        default=None,
    )

    parser.add_argument(
        "--scope",
        help="Set scan scope",
        default="folder",
        choices=["url", "page", "folder", "subdomain", "domain", "punk"]
    )

    parser.add_argument(
        "-m", "--module",
        dest="modules", default=None,
        help="List of modules to load",
        metavar="MODULES_LIST"
    )

    group.add_argument(
        "--list-modules",
        action="store_true",
        help="List Wapiti attack modules and exit"
    )

    parser.add_argument(
        "-l", "--level",
        metavar="LEVEL",
        dest="level",
        help="Set attack level",
        default=1,
        type=int,
        choices=[1, 2]
    )

    parser.add_argument(
        "-p", "--proxy",
        default=argparse.SUPPRESS,
        help="Set the HTTP(S) proxy to use. Supported: http(s) and socks proxies",
        metavar="PROXY_URL",
        dest="proxy"
    )

    parser.add_argument(
        "--tor",
        action="store_true",
        help="Use Tor listener (127.0.0.1:9050)"
    )

    parser.add_argument(
        "--mitm-port",
        dest="mitm_port",
        default=argparse.SUPPRESS,
        help="Instead of crawling, launch an intercepting proxy on the given port",
        metavar="PORT",
        type=int
    )

    parser.add_argument(
        "--headless",
        dest="headless",
        default="no",
        help="Use a Firefox headless crawler for browsing (slower). Use 'both' to run standard then headless.",
        choices=["no", "hidden", "visible", "both"]
    )

    parser.add_argument(
        "--wait",
        dest="wait_time",
        default=2.,
        help="Wait the specified amount of seconds before analyzing a webpage (headless mode only)",
        metavar="TIME",
        type=float
    )

    add_authentication_arguments(parser)

    parser.add_argument(
        "-c", "--cookie",
        help=(
            "Set a JSON cookie file to use (see wapiti-getcookie). "
            "To log in through a browser, use --browser-login."
        ),
        default=argparse.SUPPRESS,
        metavar="COOKIE_FILE"
    )

    parser.add_argument(
        "-C", "--cookie-value",
        default=argparse.SUPPRESS,
        help=("Set a cookie to use for every request for authenticated scan.\n"
              "You can put multiple cookies separated by semicolons as a value"
              ),
        metavar="COOKIE_VALUE",
        dest="cookie_value"
    )

    parser.add_argument(
        "--jwt",
        default=argparse.SUPPRESS,
        help="Set a JWT token use for every request for authenticated scan.",
        metavar="JWT",
        dest="jwt"
    )

    parser.add_argument(
        "--drop-set-cookie",
        action="store_true",
        help="Ignore Set-Cookie header from HTTP responses"
    )

    parser.add_argument(
        "--skip-crawl",
        action="store_true",
        help="Don't resume the scanning process, attack URLs scanned during a previous session"
    )

    parser.add_argument(
        "--resume-crawl",
        action="store_true",
        help="Resume the scanning process (if stopped) even if some attacks were previously performed"
    )

    parser.add_argument(
        "--flush-attacks",
        action="store_true",
        help="Flush attack history and vulnerabilities for the current session"
    )

    parser.add_argument(
        "--flush-session",
        action="store_true",
        help="Flush everything that was previously found for this target (crawled URLs, vulns, etc)"
    )

    parser.add_argument(
        "--store-session",
        help="Directory where to store attack history and session data.",
        default=None,
        metavar="PATH",
    )

    parser.add_argument(
        "--store-config",
        help="Directory where to store configuration databases.",
        default=None,
        metavar="PATH",
    )

    parser.add_argument(
        "-s", "--start",
        action="append",
        default=[],
        help="Adds a url to start scan with",
        metavar="URL",
        dest="starting_urls"
    )

    parser.add_argument(
        "-x", "--exclude",
        action="append",
        default=[],
        help="Adds a url to exclude from the scan",
        metavar="URL",
        dest="excluded_urls"
    )

    parser.add_argument(
        "-r", "--remove",
        action="append",
        default=[],
        help="Remove this parameter from urls",
        metavar="PARAMETER",
        dest="excluded_parameters"
    )

    parser.add_argument(
        "--skip",
        action="append",
        default=[],
        help="Skip attacking given parameter(s)",
        metavar="PARAMETER",
        dest="skipped_parameters"
    )

    parser.add_argument(
        "-d", "--depth",
        help="Set how deep the scanner should explore the website",
        type=int, default=40
    )

    parser.add_argument(
        "--max-files-per-dir",
        metavar="MAX",
        help="Set how many pages the scanner should explore per directory",
        type=int, default=0
    )

    parser.add_argument(
        "--max-scan-time",
        metavar="SECONDS",
        help="Set how many seconds you want the scan to last (floats accepted)",
        type=float, default=None
    )

    parser.add_argument(
        "--max-attack-time",
        metavar="SECONDS",
        help="Set how many seconds you want each attack module to last (floats accepted)",
        type=float, default=None
    )

    parser.add_argument(
        "--max-parameters",
        metavar="MAX",
        help="URLs and forms having more than MAX input parameters will be erased before attack.",
        type=int, default=0
    )

    parser.add_argument(
        "--max-same-name",
        metavar="MAX",
        help=(
            "Attack at most MAX parameters sharing the same name in a request, the last one included "
            f"(default: {DEFAULT_MAX_SAME_NAME}, the first and the last; 0: no limit)"
        ),
        type=int, default=DEFAULT_MAX_SAME_NAME
    )

    parser.add_argument(
        "-S", "--scan-force",
        metavar="FORCE",
        help=(
            "Easy way to reduce the number of scanned and attacked URLs.\n"
            "Possible values: paranoid, sneaky, polite, normal, aggressive, insane"
        ),
        choices=["paranoid", "sneaky", "polite", "normal", "aggressive", "insane"],
        default="normal"
    )

    parser.add_argument(
        "--tasks",
        metavar="tasks",
        help="Number of concurrent tasks to use for the exploration (crawling) of the target.",
        type=int, default=32
    )

    parser.add_argument(
        "--external-endpoint",
        metavar="EXTERNAL_ENDPOINT_URL",
        default=argparse.SUPPRESS,
        help="Url serving as endpoint for target"
    )

    parser.add_argument(
        "--internal-endpoint",
        metavar="INTERNAL_ENDPOINT_URL",
        default=argparse.SUPPRESS,
        help="Url serving as endpoint for attacker"
    )

    parser.add_argument(
        "--endpoint",
        metavar="ENDPOINT_URL",
        default="https://wapiti3.ovh/",
        help="Url serving as endpoint for both attacker and target"
    )

    parser.add_argument(
        "--dns-endpoint",
        metavar="DNS_ENDPOINT_DOMAIN",
        default="dns.wapiti3.ovh",
        help="Domain serving as DNS endpoint for Log4Shell attack"
    )

    parser.add_argument(
        "-t", "--timeout",
        type=float, default=10.0,
        help="Set timeout for requests",
        metavar="SECONDS"
    )

    parser.add_argument(
        "-H", "--header",
        action="append",
        default=[],
        help="Set a custom header to use for every requests",
        metavar="HEADER",
        dest="headers"
    )

    parser.add_argument(
        "-A", "--user-agent",
        default=argparse.SUPPRESS,
        help="Set a custom user-agent to use for every requests",
        metavar="AGENT",
        dest="user_agent"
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
        "--color",
        action="store_true",
        help="Colorize output"
    )

    parser.add_argument(
        "-v", "--verbose",
        metavar="LEVEL",
        dest="verbosity",
        help="Set verbosity level (0: quiet, 1: normal, 2: verbose)",
        default=0,
        type=int,
        choices=range(0, 3)
    )

    parser.add_argument(
        "--log",
        metavar="OUTPUT_PATH",
        default=None,
        help="Output log file"
    )

    parser.add_argument(
        "-f", "--format",
        metavar="FORMAT",
        help="Set output format. Supported: " + ", ".join(sorted(GENERATORS)) + ". Default is html.",
        default="html",
        choices=GENERATORS.keys()
    )

    parser.add_argument(
        "-o", "--output",
        metavar="OUTPUT_PATH",
        default=argparse.SUPPRESS,
        help="Output file or folder"
    )

    parser.add_argument(
        "-dr", "--detailed-report",
        metavar="DETAILED_REPORT_LEVEL",
        dest="detailed_report_level",
        help="level 1 : include only the HTTP requests, level 2 : include HTTP requests and responses",
        default=0,
        type=int,
        choices=[1, 2]
    )

    parser.add_argument(
        "--no-bugreport",
        action="store_true",
        help="Don't send automatic bug report when an attack module fails"
    )

    group.add_argument(
        "--update",
        action="store_true",
        help="Update Wapiti attack modules and exit"
    )

    parser.add_argument(
        "--version",
        action="version",
        help="Show program's version number and exit",
        version=WAPITI_VERSION
    )

    # Custom type validator function

    parser.add_argument(
        "--cms",
        help="Choose the CMS to scan. Possible choices : drupal, joomla, magento, prestashop, spip, typo3, wp",
        metavar="CMS_LIST"
    )

    parser.add_argument(
        "--wapp-url",
        help="Provide a custom URL for updating Wappalyzer Database",
        metavar="WAPP_URL"
    )

    parser.add_argument(
        "--wapp-dir",
        help="Provide a custom directory path for updating Wappalyzer Database",
        metavar="WAPP_DIR"
    )

    return parser.parse_args()


def add_authentication_arguments(parser: argparse.ArgumentParser):
    """HTTP and login form authentication options, shared by wapiti and wapiti-getcookie."""
    parser.add_argument(
        "--auth-user",
        dest="http_user",
        action="store",
        default=argparse.SUPPRESS,
        help="Set HTTP authentication username credentials",
        metavar="USERNAME",
    )

    parser.add_argument(
        "--auth-password",
        dest="http_password",
        action="store",
        default=argparse.SUPPRESS,
        help="Set HTTP authentication password credentials",
        metavar="PASSWORD",
    )

    parser.add_argument(
        "--auth-method",
        default="basic",
        help="Set the HTTP authentication method to use",
        choices=["basic", "digest", "ntlm"]
    )

    parser.add_argument(
        "--form-user",
        dest="form_user",
        action="store",
        default=argparse.SUPPRESS,
        help="Set login form credentials",
        metavar="USERNAME"
    )

    parser.add_argument(
        "--form-password",
        dest="form_password",
        action="store",
        default=argparse.SUPPRESS,
        help="Set password form credentials",
        metavar="PASSWORD"
    )

    parser.add_argument(
        "--form-url",
        dest="form_url",
        default=argparse.SUPPRESS,
        help="Set login form URL",
        metavar="URL"
    )

    parser.add_argument(
        "--form-data",
        dest="form_data",
        default=argparse.SUPPRESS,
        help="Set login form POST data (urlencoded fields if --form-enctype is multipart/form-data)",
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
        "--form-script",
        dest="form_script",
        default=argparse.SUPPRESS,
        help="Use a custom Python authentication plugin",
        metavar="FILENAME"
    )

    parser.add_argument(
        "-sf", "--side-file",
        help="Use a .side file generated using Selenium IDE to perform an authenticated scan.",
        default=argparse.SUPPRESS,
        metavar="SIDE_FILE"
    )

    parser.add_argument(
        "--browser-login",
        dest="browser_login",
        nargs="?",
        const="",
        default=argparse.SUPPRESS,
        help="Open a browser window to log in by hand (SSO, captcha, 2FA...), then use the cookies of the browser. "
             "The window opens on URL, or on the target URL when none is given",
        metavar="URL"
    )


def url_without_credentials(url: str, args: Optional[argparse.Namespace] = None) -> str:
    """Remove userinfo (user:password@) from url, keeping it as the HTTP credentials.

    The credentials embedded in the base URL become --auth-user/--auth-password on args,
    unless those options were given explicitly. The URL itself must not keep them: the
    scope, the requests and the cookie code all derive the host from the netloc, and
    http.cookiejar would take "user:password@host" as the host, so no saved cookie
    would ever be sent (and the password would end up in the cookie file).
    """
    parts = urlparse(url)
    if parts.username is None:
        return url

    if args is not None and parts.username and "http_user" not in args and "http_password" not in args:
        # An empty user name (http://@host/) is stripped like the rest of the
        # userinfo but sets no credentials: it would send "Authorization: Basic Og=="
        args.http_user = unquote(parts.username)
        args.http_credentials_from_url = True
        args.http_password = unquote(parts.password or "")

    return urlunparse(parts._replace(netloc=parts.netloc.rpartition("@")[2]))


def proxy_from_args(args: argparse.Namespace) -> Optional[str]:
    """The proxy given by -p/--proxy in the form httpx and the browsers expect, None if there is none.

    An unusable address stops the command: silently dropping it would send the requests, and the
    credentials with them, directly to the target instead of through the proxy the operator asked for.
    """
    proxy = getattr(args, "proxy", None)
    if proxy is None:
        return None

    try:
        parts = urlparse(proxy)
        port = parts.port
    except ValueError as exception:
        raise InvalidOptionValue("-p/--proxy", f"invalid proxy URL: {exception}") from exception

    scheme = parts.scheme.lower()
    if scheme in ("socks", "socks5h"):
        # The proxy already resolves the host names with socks5, socks5h is handled the same way
        scheme = "socks5"
    if scheme not in ("http", "https", "socks5"):
        raise InvalidOptionValue("-p/--proxy", "scheme must be http, https, socks, socks5 or socks5h")
    if not parts.hostname:
        raise InvalidOptionValue("-p/--proxy", "host is missing")
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in parts.hostname):
        raise InvalidOptionValue("-p/--proxy", "host is invalid")
    if port == 0:
        raise InvalidOptionValue("-p/--proxy", "port must be between 1 and 65535")

    return urlunparse((scheme, parts.netloc, "/", "", "", ""))


def validate_output_file_path(option: str, path: str) -> None:
    """Check that path can be opened as an output file, raising InvalidOptionValue otherwise."""
    if not path:
        raise InvalidOptionValue(option, "path is empty")
    if "\x00" in path:
        raise InvalidOptionValue(option, "path contains a null byte")
    if path.endswith(os.sep) or (os.altsep and path.endswith(os.altsep)) or os.path.isdir(path):
        raise InvalidOptionValue(option, f"path is a directory: {path}")

    target = os.path.realpath(path) if os.path.islink(path) else path
    if os.path.exists(target):
        if not os.access(target, os.W_OK):
            raise InvalidOptionValue(option, f"file is not writable: {path}")
        return

    parent = os.path.dirname(target) or "."
    if not os.path.exists(parent):
        raise InvalidOptionValue(option, f"parent directory does not exist: {parent}")
    if not os.path.isdir(parent):
        raise InvalidOptionValue(option, f"parent path is not a directory: {parent}")
    if not os.access(parent, os.W_OK | os.X_OK):
        raise InvalidOptionValue(option, f"parent directory is not writable: {parent}")


def validate_output_directory_path(option: str, path: str) -> None:
    """Check that path can be used or created as an output directory, raising InvalidOptionValue otherwise."""
    if not path:
        raise InvalidOptionValue(option, "path is empty")
    if "\x00" in path:
        raise InvalidOptionValue(option, "path contains a null byte")

    if os.path.isdir(path):
        if not os.access(path, os.W_OK | os.X_OK):
            raise InvalidOptionValue(option, f"directory is not writable: {path}")
        return

    if os.path.lexists(path):
        raise InvalidOptionValue(option, f"path exists and is not a directory: {path}")

    current = os.path.abspath(path)
    while not os.path.lexists(current):
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent

    if not os.path.isdir(current):
        raise InvalidOptionValue(option, f"parent path is not a directory: {current}")
    if not os.access(current, os.W_OK | os.X_OK):
        raise InvalidOptionValue(option, f"parent directory is not writable: {current}")

def validate_http_url(option: str, url: str) -> None:
    """Check that url is a usable http(s) URL with a host and valid port, raising InvalidOptionValue otherwise."""
    try:
        parts = web_urlparse(url)
        port = parts.port
    except ValueError as exception:
        raise InvalidOptionValue(option, f"invalid URL ({exception}): {url}") from exception

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidOptionValue(option, f"URL scheme must be http or https: {url}")
    if not parts.hostname:
        raise InvalidOptionValue(option, f"URL host is missing: {url}")
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in parts.hostname):
        raise InvalidOptionValue(option, f"URL host is invalid: {url}")
    if port == 0:
        raise InvalidOptionValue(option, f"URL port must be between 1 and 65535: {url}")


def validate_timeout(timeout: float) -> None:
    """Check that -t/--timeout is a finite positive number, raising InvalidOptionValue otherwise."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise InvalidOptionValue(
            "-t/--timeout", f"must be a finite number greater than 0, got {timeout}"
        )


def headers_from_args(args: argparse.Namespace) -> Dict[str, str]:
    """The headers given by -H, by name. Values without a colon are ignored."""
    headers = {}
    for custom_header in args.headers:
        if ":" in custom_header:
            name, value = custom_header.split(":", 1)
            if not name.isascii():
                # The value can hold any character but HTTP can't carry such a name: every request would fail
                raise InvalidOptionValue("-H", f"{name!a} is not a valid header name")
            headers[name.strip()] = value.strip()
    return headers


def http_credential_from_args(args: argparse.Namespace) -> Optional[HttpCredential]:
    """The HTTP credentials given by --auth-user/--auth-password, None if there are none."""
    if ("http_user" in args) != ("http_password" in args):
        raise InvalidOptionValue("--auth-user and --auth-password", "Both options are required when one is used")

    if "http_user" in args:
        return HttpCredential(
            args.http_user, args.http_password, args.auth_method,
            from_url=getattr(args, "http_credentials_from_url", False),
        )

    return None


def _form_url(args: argparse.Namespace, default_url: Optional[str], options: str) -> str:
    if "form_url" in args:
        return args.form_url
    if default_url:
        return default_url
    raise InvalidOptionValue("--form-url", f"This option is required when {options} is used")


def form_credential_from_args(args: argparse.Namespace, default_url: Optional[str] = None) -> Optional[FormCredential]:
    """The login form credentials given by --form-user/--form-password, None if there are none.

    The login page is --form-url, or default_url when that option is not given.
    """
    if ("form_user" in args) != ("form_password" in args):
        raise InvalidOptionValue("--form-user and --form-password", "Both options are required when one is used")

    if "form_user" not in args:
        return None

    username, password = args.form_user, args.form_password

    return FormCredential(username, password, _form_url(args, default_url, "--form-user and --form-password"))


def raw_credential_from_args(args: argparse.Namespace, default_url: Optional[str] = None) -> Optional[RawCredential]:
    """The raw login data given by --form-data, None if there is none.

    The data is sent to --form-url, or to default_url when that option is not given.
    """
    if "form_data" not in args:
        return None

    return RawCredential(args.form_data, _form_url(args, default_url, "--form-data"), args.form_enctype)
