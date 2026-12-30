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
import asyncio
import math
import os
import signal
import sys
import threading
from argparse import Namespace
from importlib import import_module
from inspect import getdoc
from pathlib import Path
from sqlite3 import OperationalError
from typing import Dict

import httpx
from httpx import RequestError

from wapitiCore.attack.active_scanner import module_to_class_name
from wapitiCore.attack.modules.core import all_modules, common_modules, passive_modules, resolve_module_settings
from wapitiCore.controller.exceptions import InvalidOptionValue
from wapitiCore.net.sql_persister import IncompatibleSessionError
from wapitiCore.controller.wapiti import Wapiti
from wapitiCore.main.banners import print_banner, print_easter_eggs
from wapitiCore.net.web import is_valid_url, urlparse
from wapitiCore.parsers.commandline import (
    parse_args, http_credential_from_args, form_credential_from_args, raw_credential_from_args,
    proxy_from_args, url_without_credentials, headers_from_args,
    validate_output_file_path, validate_output_directory_path, validate_http_url, validate_timeout,
)
from wapitiCore.main.log import logging, log_blue
from wapitiCore.net.auth import (async_try_form_login, load_form_script, check_http_auth, login_with_raw_data,
                                 authenticate_with_side_file, authenticate_in_browser)
from wapitiCore.net import Request
from wapitiCore.report import GENERATORS
from wapitiCore.parsers.swagger import Swagger

global_stop_event = asyncio.Event()

PASSIVE_MODULES_DIR = Path(__file__).parent.parent / "attack" / "modules" / "passive"


def inner_ctrl_c_signal_handler(_, __):
    logging.info("Waiting for running crawler tasks to finish, please wait.")
    global_stop_event.set()


def fix_url_path(url: str):
    """Fix the url path if it's not defined"""
    return url if urlparse(url).path else url + '/'


def is_valid_endpoint(url_type, url: str):
    """Verify if the url provided has the right format"""
    try:
        parts = urlparse(url)
        _ = parts.port
    except ValueError:
        logging.error("Error: %s has an invalid port number: %s", url_type, url)
        return False

    if parts.params or parts.query or parts.fragment:
        logging.error("Error: %s must not contain params, query or fragment!", url_type)
        return False
    if parts.scheme in ("http", "https") and parts.netloc:
        return True

    logging.error("Error: %s must contain scheme and host", url_type)
    return False


def is_mod_cms_set(args):
    if args.modules and "cms" in args.modules:
        return True

    logging.error("Error: Invalid option --cms, module cms is required when this option is used")
    return False


def is_mod_wapp_or_update_set(args):
    if (args.modules and "wapp" in args.modules) or args.update:
        return True
    return False


def validate_cms_choices(cms_value):
    allowed_cms = ["drupal", "joomla", "magento", "prestashop", "spip", "typo3", "wp"]
    cms_list = cms_value.split(',')
    for cms in cms_list:
        if cms not in allowed_cms:
            logging.error("Invalid CMS choice: %s. Choose from %s", cms_value, {', '.join(allowed_cms)})
            return False
    return True


def ping(url: str):
    try:
        httpx.get(url, timeout=5)
    except RequestError:
        return False
    return True


def passive_module_classes() -> Dict[str, type]:
    """Classes of the passive modules, by module name.

    Passive modules live in their own package and their file name may differ from their name
    (mod_cookie_flags.py holds the cookieflags module), so they can't be imported by name.
    """
    classes = {}
    for module_file in sorted(PASSIVE_MODULES_DIR.glob("mod_*.py")):
        try:
            mod = import_module("wapitiCore.attack.modules.passive." + module_file.stem)
        except ImportError:
            continue
        module_class = getattr(mod, module_to_class_name(module_file.stem), None)
        if module_class is not None:
            classes[module_class.name] = module_class
    return classes


def handle_special_commands(args: Namespace):
    """Handle special commands before main processing."""
    if args.scope == "punk":
        print("[*] Do you feel lucky punk?")

    if args.list_modules:
        print("[*] Available modules:")
        passive_classes = passive_module_classes()
        for module_name in sorted(all_modules):
            if module_name in passive_classes:
                module_class = passive_classes[module_name]
            else:
                try:
                    mod = import_module("wapitiCore.attack.mod_" + module_name)
                except ImportError:
                    continue
                module_class = getattr(mod, module_to_class_name(module_name))

            tags = []
            if module_name in passive_modules:
                tags.append("passive")
            if module_name in common_modules:
                tags.append("used by default")
            suffix = f" ({', '.join(tags)})" if tags else ""
            print(f"\t{module_name}{suffix}")
            print("\t\t" + " ".join(getdoc(module_class).split()))
            print('')
        sys.exit()


def validate_basic_args(args: Namespace):
    """Validate base arguments and exit in case of problems."""
    if args.tasks < 1:
        logging.error("Number of concurrent tasks must be 1 or above!")
        sys.exit(2)

    try:
        validate_http_url("-u/--url", args.base_url)
    except InvalidOptionValue as exception:
        logging.error("Invalid base URL: %s", exception)
        sys.exit(2)

    # Credentials in the base URL become the HTTP credentials, the URL keeps only the host
    return url_without_credentials(fix_url_path(args.base_url), args)


def validate_numeric_args(args: Namespace):
    """Validate numeric CLI options that would otherwise fail or misbehave at runtime."""
    validate_timeout(args.timeout)

    if not math.isfinite(args.wait_time) or args.wait_time < 0:
        raise InvalidOptionValue(
            "--wait", f"must be a finite number 0 or greater, got {args.wait_time}"
        )

    if args.max_scan_time is not None and (not math.isfinite(args.max_scan_time) or args.max_scan_time <= 0):
        raise InvalidOptionValue(
            "--max-scan-time", f"must be a finite number greater than 0, got {args.max_scan_time}"
        )

    if args.max_attack_time is not None and (not math.isfinite(args.max_attack_time) or args.max_attack_time <= 0):
        raise InvalidOptionValue(
            "--max-attack-time", f"must be a finite number greater than 0, got {args.max_attack_time}"
        )

    if "mitm_port" in args and not 0 < args.mitm_port < 65536:
        raise InvalidOptionValue("--mitm-port", f"port must be between 1 and 65535, got {args.mitm_port}")

    if args.depth < 0:
        raise InvalidOptionValue("-d/--depth", f"must be 0 or greater, got {args.depth}")

    if args.max_files_per_dir < 0:
        raise InvalidOptionValue("--max-files-per-dir", f"must be 0 or greater, got {args.max_files_per_dir}")

    if args.max_parameters < 0:
        raise InvalidOptionValue("--max-parameters", f"must be 0 or greater, got {args.max_parameters}")

    if args.max_same_name < 0:
        raise InvalidOptionValue("--max-same-name", f"must be 0 or greater, got {args.max_same_name}")


def validate_output_paths(args: Namespace):
    """Validate --log and -o/--output paths before starting the scan."""
    if args.log is not None:
        validate_output_file_path("--log", args.log)

    if "output" in args:
        if args.format == "html":
            validate_output_directory_path("-o/--output", args.output)
        else:
            validate_output_file_path("-o/--output", args.output)


def create_base_request(url, args):
    """Generate base Request object."""
    if args.data:
        return Request(url, method="POST", post_params=args.data)

    return Request(url)


async def configure_wapiti_basic_settings(wap, args):
    """Configure Wapiti's base settings."""
    if args.log is not None:
        try:
            wap.set_logfile(args.log)
        except OSError as exception:
            raise InvalidOptionValue("--log", str(exception)) from exception

    if "proxy" in args:
        wap.set_proxy(args.proxy)

    if args.tor:
        wap.set_proxy("socks5://127.0.0.1:9050/")

    await wap.set_headless(args.headless)
    wap.set_wait_time(args.wait_time)
    wap.set_max_depth(args.depth)
    wap.set_max_files_per_dir(args.max_files_per_dir)
    wap.set_scan_force(args.scan_force)
    wap.set_max_scan_time(args.max_scan_time)
    wap.active_scanner.set_max_attack_time(args.max_attack_time)
    wap.verbosity(args.verbosity)
    wap.set_timeout(args.timeout)

    if args.detailed_report_level:
        wap.set_detail_report(args.detailed_report_level)
    if args.color:
        wap.set_color()
    if args.no_bugreport:
        wap.active_scanner.set_bug_reporting(False)
    if args.drop_set_cookie:
        wap.set_drop_cookies()
    if "output" in args:
        wap.set_output_file(args.output)

    wap.set_report_generator_type(args.format)
    wap.set_verify_ssl(bool(args.check_ssl))


def build_attack_options_from_args(args: Namespace) -> dict:
    attack_options = {
        "level": args.level,
        "timeout": args.timeout,
        "tasks": args.tasks,
        "headless": args.headless,
        "excluded_urls": args.excluded_urls,
        "max_attack_time": args.max_attack_time,
        "max_same_name": args.max_same_name,
    }

    if "dns_endpoint" in args:
        attack_options["dns_endpoint"] = args.dns_endpoint

    if "endpoint" in args:
        endpoint = fix_url_path(args.endpoint)
        if is_valid_endpoint("ENDPOINT", endpoint):
            attack_options["external_endpoint"] = endpoint
            attack_options["internal_endpoint"] = endpoint
        else:
            raise InvalidOptionValue("--endpoint", args.endpoint)

    if "external_endpoint" in args:
        external_endpoint = fix_url_path(args.external_endpoint)
        if is_valid_endpoint("EXTERNAL ENDPOINT", external_endpoint):
            attack_options["external_endpoint"] = external_endpoint
        else:
            raise InvalidOptionValue("--external-endpoint", external_endpoint)

    if "internal_endpoint" in args:
        internal_endpoint = fix_url_path(args.internal_endpoint)
        if is_valid_endpoint("INTERNAL ENDPOINT", internal_endpoint):
            if ping(internal_endpoint):
                attack_options["internal_endpoint"] = internal_endpoint
            else:
                logging.error("Error: Internal endpoint URL must be accessible from Wapiti!")
                raise InvalidOptionValue("--internal-endpoint", internal_endpoint)
        else:
            raise InvalidOptionValue("--internal-endpoint", internal_endpoint)

    if args.cms:
        allowed_cms = ["drupal", "magento", "joomla", "prestashop", "spip", "typo3", "wp"]
        if not is_mod_cms_set(args):
            raise InvalidOptionValue("--cms", "module cms is required when --cms is used")
        if not validate_cms_choices(args.cms):
            raise InvalidOptionValue("--cms", f"Invalid CMS choice: {args.cms}. Choose from {', '.join(allowed_cms)}")
        attack_options["cms"] = args.cms

    if args.modules and "cms" in args.modules and not args.cms:
        attack_options["cms"] = "drupal,magento,joomla,prestashop,spip,typo3,wp"

    if args.wapp_url:
        if not is_mod_wapp_or_update_set(args):
            raise InvalidOptionValue("--wapp-url", "module wapp or --update option is required when --wapp-url is used")
        url_value = fix_url_path(args.wapp_url)
        if is_valid_url(url_value):
            attack_options["wapp_url"] = url_value
        else:
            raise InvalidOptionValue("--wapp-url", url_value)

    if args.wapp_dir:
        if not is_mod_wapp_or_update_set(args):
            raise InvalidOptionValue("--wapp-dir", "module wapp or --update option is required when --wapp-dir is used")
        dir_value = args.wapp_dir
        if os.path.isdir(dir_value):
            attack_options["wapp_dir"] = dir_value
        else:
            raise InvalidOptionValue("--wapp-dir", dir_value)

    if args.update and not args.wapp_url and not args.wapp_dir:
        attack_options["wapp_url"] = "https://raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/main/"

    if args.skipped_parameters:
        attack_options["skipped_parameters"] = set(args.skipped_parameters)

    return attack_options


# pylint: disable=too-many-locals,too-many-branches,too-many-statements
async def wapiti_main():
    print_banner()
    args = parse_args()

    handle_special_commands(args)
    url = validate_basic_args(args)
    try:
        validate_numeric_args(args)
        if "proxy" in args:
            args.proxy = proxy_from_args(args)
        validate_output_paths(args)
    except InvalidOptionValue as msg:
        logging.error(msg)
        sys.exit(2)
    base_request = create_base_request(url, args)

    wap = Wapiti(base_request, scope=args.scope, session_dir=args.store_session, config_dir=args.store_config)

    try:
        await configure_wapiti_basic_settings(wap, args)
        print_easter_eggs()
        attack_options = build_attack_options_from_args(args)
    except InvalidOptionValue as msg:
        logging.error(msg)
        sys.exit(2)

    if args.update:
        await wap.init_persister()
        log_blue("[*] Updating modules")
        wap.active_scanner.set_attack_options(attack_options)
        if not await wap.active_scanner.update(args.modules):
            sys.exit(1)
        sys.exit()

    if args.swagger_uri:
        swagger = Swagger(swagger_url=args.swagger_uri, base_url=url, crawler_configuration=wap.crawler_configuration)
        nb_out = 0
        try:
            for request in await swagger.get_requests():
                if wap.target_scope.check(request):
                    wap.add_start_url(request)
                else:
                    nb_out += 1
        except (ValueError, OSError, RuntimeError, RequestError) as exception:
            # OSError: file not found, unreadable... RequestError: connection error, too many redirects...
            logging.error(InvalidOptionValue("--swagger", f"Could not use the swagger file: {exception}"))
            sys.exit(2)

        if nb_out > 0:
            logging.warning("[!] %s out of scope requests from the Swagger file are not added.", nb_out)

    try:
        for start_url in args.starting_urls:
            if start_url.lower().startswith(("http://", "https://")):
                validate_http_url("-s", start_url)
                wap.add_start_url(Request(start_url))
            elif os.path.isfile(start_url):
                try:
                    with open(start_url, encoding="UTF-8") as url_fd:
                        for urlline in url_fd:
                            urlline = urlline.strip()
                            if urlline.lower().startswith(("http://", "https://")):
                                validate_http_url("-s", urlline)
                                wap.add_start_url(Request(urlline))
                except UnicodeDecodeError as exception:
                    logging.error("Error: File given with the -s option must be UTF-8 encoded !")
                    raise InvalidOptionValue("-s", start_url) from exception
            else:
                raise InvalidOptionValue('-s', start_url)

        for exclude_url in args.excluded_urls:
            if exclude_url.startswith(("http://", "https://")):
                wap.add_excluded_url(exclude_url)
            else:
                raise InvalidOptionValue("-x", exclude_url)

        if "mitm_port" in args:
            wap.set_intercepting_proxy_port(args.mitm_port)

        # HTTP credentials first: --side-file and --browser-login open a
        # browser on the target and need them in the configuration.
        http_credential = http_credential_from_args(args)
        if http_credential:
            wap.set_http_credentials(http_credential)

        if "side_file" in args:
            wap.crawler_configuration.cookies = await authenticate_with_side_file(
                wap.crawler_configuration, args.side_file, args.headless
            )

        if "browser_login" in args:
            login_url = args.browser_login or url
            validate_http_url("--browser-login", login_url)
            if await authenticate_in_browser(wap.crawler_configuration, login_url, url) is None:
                logging.error("The login in the browser failed, stopping")
                sys.exit(1)

        if "cookie" in args:
            if os.path.isfile(args.cookie):
                wap.set_cookie_file(args.cookie)
            elif args.cookie.lower() in ("chrome", "firefox"):
                raise InvalidOptionValue(
                    "-c",
                    f"{args.cookie}: cookies are no longer read from your browser, log in with --browser-login instead"
                )
            else:
                raise InvalidOptionValue("-c", args.cookie)

        if args.drop_set_cookie:
            wap.set_drop_cookies()

        form_credential = form_credential_from_args(args)
        raw_credential = raw_credential_from_args(args)

        for bad_param in args.excluded_parameters:
            wap.add_bad_param(bad_param)

        try:
            activated_modules = resolve_module_settings(args.modules)
        except ValueError as exception:
            raise InvalidOptionValue(
                "-m", f"Invalid module specified: {exception}"
            ) from exception
        wap.active_scanner.set_modules(activated_modules)
        wap.passive_scaner.set_modules(activated_modules)

        if "user_agent" in args:
            wap.add_custom_header("User-Agent", args.user_agent)

        if "cookie_value" in args:
            wap.add_custom_header("Cookie", args.cookie_value)

        if "jwt" in args:
            wap.add_custom_header("Authorization", f"Bearer {args.jwt}")

        for name, value in headers_from_args(args).items():
            wap.add_custom_header(name, value)

        if args.format not in GENERATORS:
            raise InvalidOptionValue("-f", args.format)

        wap.active_scanner.set_attack_options(attack_options)

        if args.flush_session:
            await wap.flush_session()

        await wap.init_persister()
        if args.flush_attacks:
            await wap.flush_attacks()

    except (InvalidOptionValue, IncompatibleSessionError) as msg:
        logging.error(msg)
        sys.exit(2)

    assert os.path.exists(wap.history_file)

    if http_credential:
        if not await check_http_auth(wap.crawler_configuration):
            logging.warning("[!] HTTP authentication failed, a 4xx status code was received")
            return

    if "form_script" in args:
        await load_form_script(
            args.form_script,
            wap.crawler_configuration,
            form_credential,  # Either None or filled
            wap.headless_mode
        )
    elif raw_credential:
        await login_with_raw_data(wap.crawler_configuration, raw_credential)
    elif form_credential:
        is_logged_in, form, excluded_urls = await async_try_form_login(
            wap.crawler_configuration,
            form_credential,
            wap.headless_mode,
            scope=wap.target_scope,
        )
        wap.set_auth_state(is_logged_in, form, form_credential.url)
        for url in excluded_urls:
            # Logout links come from the target: they are excluded as they are, a "*" is not a wildcard
            wap.add_excluded_url(url, literal=True)

    try:
        if not args.skip_crawl:
            if await wap.have_attacks_started() and not args.resume_crawl:
                pass
            else:
                if await wap.has_scan_started():
                    logging.info("[*] Resuming scan from previous session, please wait")

                await wap.load_scan_state()
                signal.signal(signal.SIGINT, inner_ctrl_c_signal_handler)
                try:
                    await wap.browse(global_stop_event, parallelism=args.tasks)
                finally:
                    signal.signal(signal.SIGINT, signal.SIG_DFL)
                    await wap.save_scan_state()

        if args.max_parameters:
            count = await wap.persister.remove_big_requests(args.max_parameters)
            logging.info(
                "[*] %s URLs and forms having more than %s parameters were removed.",
                count,
                args.max_parameters
            )

        logging.info("[*] Wapiti found %s URLs and forms during the scan", await wap.count_resources())

        await wap.init_report()
        if await wap.active_scanner.attack():
            await wap.write_report()

    except OperationalError:
        logging.error(
            "[!] Can't store information in persister. SQLite database must have been locked by another process"
        )
        logging.error("[!] You should unlock and launch Wapiti again.")
    except SystemExit:
        pass


# Safety net: if the asyncio event loop shutdown deadlocks, force the process
# out after this many seconds. A normal shutdown finishes in well under a
# second, so this timer is disarmed long before it can fire.
SHUTDOWN_WATCHDOG_TIMEOUT = 5.0


def _force_process_exit():
    # Called from a watchdog thread when the event loop teardown hangs.
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(0)  # pylint: disable=protected-access


def wapiti_asyncio_wrapper():
    # We can't simply call asyncio.run(): its shutdown step cancels the tasks
    # left pending and waits for them to complete. When the user interrupts an
    # attack (Ctrl+C), the attack tasks still hold aiosqlite connections and
    # SQLAlchemy tries to tear them down while they are being cancelled. With
    # aiosqlite >= 0.22 on Python 3.13 that connection close never completes,
    # so the shutdown hangs forever and Wapiti has to be killed (see #802).
    #
    # The report and the session database are already flushed once wapiti_main()
    # returns, so we run the coroutine through an explicit asyncio.Runner and
    # arm a watchdog around its close() step: a clean shutdown disarms it at
    # once, a deadlocked one lets the watchdog force a graceful exit.
    watchdog = threading.Timer(SHUTDOWN_WATCHDOG_TIMEOUT, _force_process_exit)
    watchdog.daemon = True
    try:
        with asyncio.Runner() as runner:
            try:
                runner.run(wapiti_main())
            finally:
                watchdog.start()
    finally:
        watchdog.cancel()
