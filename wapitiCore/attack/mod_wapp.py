#!/usr/bin/env python3
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2020-2026 Nicolas Surribas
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
import json
import lzma
import os
import asyncio
import shutil
import string
from typing import Dict, Tuple, Optional, List, AsyncIterator
import re
from urllib.parse import quote_plus

from httpx import RequestError
# pylint: disable=protected-access
from playwright._impl._errors import TargetClosedError
from playwright.async_api import async_playwright, Error as PlaywrightError

from wapitiCore.attack.cve.checker import (
    CVEChecker, cvss_score_to_wapiti_level, CVE_DIRECTORY, SUPPORTED_SOFTWARES, is_cve_supported_software
)
from wapitiCore.controller.exceptions import InvalidOptionValue, UpdateError
from wapitiCore.definitions.vulnerable_software_version import VulnerableSoftwareFinding
from wapitiCore.main.log import logging, log_blue, log_severity
from wapitiCore.net.web import is_valid_url
from wapitiCore.attack.attack import Attack, valid_release_assets
from wapitiCore.net.response import Response
from wapitiCore.wappalyzer.wappalyzer import Wappalyzer, ApplicationData, ApplicationDataException
from wapitiCore.definitions.fingerprint import SoftwareNameDisclosureFinding
from wapitiCore.definitions.fingerprint_webserver import WebServerVersionDisclosureFinding
from wapitiCore.definitions.fingerprint_webapp import SoftwareVersionDisclosureFinding
from wapitiCore.net import Request

MSG_TECHNO_VERSIONED = "{0} {1} detected"
MSG_CATEGORIES = "  -> Categories: {0}"
MSG_GROUPS = "  -> Group(s): {0}"
MSG_CPE = "  -> CPE: {0}"

BULK_SIZE = 50
VERSION_REGEX = re.compile(r"^\d[\w.-]*$")

SCRIPT = """
(wapiti_tests) => {
    function resolvePath(path) {
        try {
            return path.split('.').reduce((acc, key) => {
                if (acc === undefined || acc === null) return undefined;
                return acc[key];
            }, window);
        } catch(e) {
            return undefined;
        }
    }

    var wapiti_results = {};
    for (var js_tech in wapiti_tests) {
        var js_tech_results = [];
        for (var i in wapiti_tests[js_tech]) {
            var path = wapiti_tests[js_tech][i];
            var value = resolvePath(path);
            if (value !== undefined) {
                js_tech_results.push([String(value), path]);
            }
        }
        if (js_tech_results.length) {
            wapiti_results[js_tech] = js_tech_results;
        }
    }
    return wapiti_results;
}
"""


def _is_valid_json(response):
    try:
        return json.loads(response.content)
    except (ValueError, RecursionError):
        return False


def is_json_file(filepath):
    try:
        with open(filepath, 'r', encoding="utf-8") as f:
            json.load(f)
    except json.JSONDecodeError as json_error:
        raise ValueError(f"{filepath} is not a valid JSON.") from json_error
    except FileNotFoundError as file_not_found_error:
        raise OSError(f"{filepath} does not exist !") from file_not_found_error
    return True


def merge_json_files(directory_path, output_file):
    # Get a list of all files in the directory
    files = [f for f in os.listdir(directory_path) if f.endswith('.json')]

    # Check if there are any JSON files in the directory
    if not files:
        raise OSError(f"{directory_path} does not contain any file !")

    # Initialize an empty dictionary to store the merged JSON data
    merged_data = {}

    # Iterate through each JSON file and merge its contents
    for file_name in files:
        file_path = os.path.join(directory_path, file_name)

        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                file_data = json.load(file)
        except json.JSONDecodeError as json_error:
            raise ValueError(f"{file_name} is not a valid JSON.") from json_error

        if not isinstance(file_data, dict):
            raise ValueError(f"{file_name} is not a JSON object.")
        merged_data.update(file_data)

    # Write the merged JSON data to the output file
    with open(output_file, 'w', encoding='utf-8') as output:
        json.dump(merged_data, output, ensure_ascii=False, indent=2)


def get_tests(data: dict):
    tests = {}

    for tech in data:
        if "js" not in data[tech] or not data[tech]["js"]:
            continue

        tuples = sorted(data[tech]["js"].items(), key=lambda x: len(x[1]), reverse=True)
        tests[tech] = [key_value[0] for key_value in tuples]
        if len(tests) >= BULK_SIZE:
            yield tests
            tests = {}

    if tests:
        yield tests


def _is_valid_cve_data(content: bytes) -> bool:
    try:
        cves = json.loads(lzma.decompress(content))
    except (lzma.LZMAError, ValueError, RecursionError):
        return False

    # An empty list would silently remove all the findings
    return isinstance(cves, list) and bool(cves) and all(isinstance(cve, dict) and "id" in cve for cve in cves)


def _is_valid_cve_file(file_path: str) -> bool:
    if not os.path.isfile(file_path):
        return False

    with open(file_path, "rb") as file:
        return _is_valid_cve_data(file.read())


class ModuleWapp(Attack):
    """
    Identify web technologies used by the web server using Wappalyzer database.
    """

    name = "wapp"
    passive_scan_responses = False

    BASE_URL = Attack.wapp_url
    WAPP_DIR = Attack.wapp_dir
    WAPP_CATEGORIES = "categories.json"
    WAPP_GROUPS = "groups.json"
    WAPP_TECHNOLOGIES = "technologies.json"
    user_config_dir = None
    finished = False
    # Store the gitlab private token from env variable
    gitlab_private_token = None

    def __init__(self, crawler, persister, attack_options, crawler_configuration):
        Attack.__init__(self, crawler, persister, attack_options, crawler_configuration)
        self.user_config_dir = self.persister.CONFIG_DIR
        if not os.path.isdir(self.user_config_dir):
            os.makedirs(self.user_config_dir)

        self._cve_checker = CVEChecker(self.user_config_dir)
        self._nvd_release_data: Optional[dict] = None

    async def copy_files_to_conf(self, files_to_copy: List[str]):
        """
        This function copies wapp DB files specified as arguments to the config directory.
        """
        for source_file in files_to_copy:
            # Check if a file exists before attempting to copy
            if not os.path.isfile(source_file):
                logging.error("Warning: File %s does not exist, skipping.", source_file)
                continue

            # Construct the destination file path using the filename
            destination_file = os.path.join(self.user_config_dir, os.path.basename(source_file))

            try:
                shutil.copy(source_file, destination_file)
                logging.info("Copied %s to %s", source_file, destination_file)
            except shutil.Error as err:
                logging.error("Error copying %s: %s", source_file, err)

    async def update(self):
        nvd_error = None
        try:
            await self.update_nvd()
        except (UpdateError, OSError) as exception:
            # The Wappalyzer database comes from another place
            logging.error(exception)
            nvd_error = exception

        await self.update_wappalyzer()
        if nvd_error is not None:
            raise nvd_error

    async def update_nvd(self):
        """Update NVD archives from GitHub releases."""
        try:
            # Cached: without this, an unreachable API would be tried again for each software
            await self.get_nvd_release_data()
        except RequestError as exception:
            raise UpdateError(f"Could not fetch wapiti-scanner/nvd-web-cves CVE index: {exception}") from exception

        failures = [
            software_name for software_name in SUPPORTED_SOFTWARES
            if not await self.download_latest_release_asset(software_name, self.user_config_dir, refresh=True)
        ]
        if failures:
            raise UpdateError(f"The CVE data of these softwares could not be updated: {', '.join(failures)}")

    async def update_wappalyzer(self):
        """Update the Wappalizer from the web and load the patterns."""
        self.gitlab_private_token = os.environ.get("GITLAB_PRIVATE_TOKEN", None)

        sources = ["src/categories.json", "src/technologies/", "src/groups.json"]
        if self.gitlab_private_token:
            # file path needs to be URL-encoded
            # https://docs.gitlab.com/ee/api/repository_files.html#get-raw-file-from-repository
            sources = [quote_plus(src) for src in sources]

        wapp_categories_url = f"{self.BASE_URL}{sources[0]}"
        wapp_technologies_base_url = f"{self.BASE_URL}{sources[1]}"
        wapp_groups_url = f"{self.BASE_URL}{sources[2]}"

        if self.WAPP_DIR:
            categories_file_path = os.path.join(self.WAPP_DIR, self.WAPP_CATEGORIES)
            groups_file_path = os.path.join(self.WAPP_DIR, self.WAPP_GROUPS)
            technologies_directory_path = os.path.join(self.WAPP_DIR, "technologies/")
            technologies_file_path = os.path.join(self.WAPP_DIR, self.WAPP_TECHNOLOGIES)

            try:
                merge_json_files(technologies_directory_path, technologies_file_path)
            except (ValueError, OSError) as error:
                logging.error(error)
                raise ValueError(f"Update failed : Something went wrong with files in {self.WAPP_DIR}") from error

            try:
                if is_json_file(categories_file_path) and is_json_file(groups_file_path) \
                        and is_json_file(technologies_file_path):
                    files_list = [categories_file_path, groups_file_path, technologies_file_path]
                    try:
                        await self.copy_files_to_conf(files_list)
                    except ValueError:
                        return
                else:
                    return
            except (ValueError, OSError) as error:
                logging.error(error)
                raise ValueError(f"Update failed : Something went wrong with files in {self.WAPP_DIR}") from error

        elif self.BASE_URL:
            if not is_valid_url(self.BASE_URL):
                raise InvalidOptionValue(
                    "--wapp-url", self.BASE_URL
                )
            try:
                await self._load_wapp_database(
                    wapp_categories_url,
                    wapp_technologies_base_url,
                    wapp_groups_url
                )
            except RequestError as e:
                logging.error("RequestError occurred: %s", e)
                raise
            except IOError as e:
                raise UpdateError(f"Error writing wapp database: {e}") from e
            except ValueError as e:
                logging.error("Value error: %s", e)
                raise

    async def must_attack(self, request: Request, response: Optional[Response] = None):
        if self.finished:
            return False

        if request.method == "POST":
            return False

        return request.url == await self.persister.get_root_url()

    async def attack(self, request: Request, response: Optional[Response] = None):
        self.finished = True
        categories_file_path = os.path.join(self.user_config_dir, self.WAPP_CATEGORIES)
        groups_file_path = os.path.join(self.user_config_dir, self.WAPP_GROUPS)
        technologies_file_path = os.path.join(self.user_config_dir, self.WAPP_TECHNOLOGIES)

        try:
            await self._verify_wapp_database(categories_file_path, technologies_file_path, groups_file_path)
        except ValueError:
            return
        except UpdateError as exception:
            logging.error(exception)
            return

        try:
            application_data = ApplicationData(categories_file_path, groups_file_path, technologies_file_path)
        except FileNotFoundError as exception:
            logging.error(exception)
            logging.error("Try using --store-session option, or update apps.json using --update option.")
            return
        except ApplicationDataException as exception:
            logging.error(exception)
            return

        detected_applications, sent_request, response = await self._detect_applications(request.url, application_data)

        if detected_applications:
            log_blue("---")

        for application_name in sorted(detected_applications, key=lambda x: x.lower()):

            versions = detected_applications[application_name]["versions"]
            categories = detected_applications[application_name]["categories"]
            groups = detected_applications[application_name]["groups"]
            cpe = detected_applications[application_name]["cpe"]

            log_blue(MSG_TECHNO_VERSIONED, application_name, versions)
            log_blue(MSG_CATEGORIES, categories)
            log_blue(MSG_GROUPS, groups)
            if cpe:
                log_blue(MSG_CPE, cpe)

            log_blue("")
            await self.add_info(
                finding_class=SoftwareNameDisclosureFinding,
                request=sent_request,
                info=json.dumps(detected_applications[application_name]),
                response=response
            )

            if versions:
                if "Web servers" in categories:
                    await self.add_info(
                        finding_class=WebServerVersionDisclosureFinding,
                        request=sent_request,
                        info=json.dumps(detected_applications[application_name]),
                        response=response
                    )
                else:
                    await self.add_info(
                        finding_class=SoftwareVersionDisclosureFinding,
                        request=sent_request,
                        info=json.dumps(detected_applications[application_name]),
                        response=response
                    )

                if application_name == "Apache HTTP Server":
                    application_name = "apache"

                if is_cve_supported_software(application_name):
                    if await self.download_latest_release_asset(application_name.lower(), self.user_config_dir):
                        async for severity, message in self.get_vulnerabilities(application_name.lower(), versions):
                            log_severity(severity, "---")
                            log_severity(severity, message)
                            log_severity(severity, "---")

                            await self.add_payload(
                                finding_class=VulnerableSoftwareFinding,
                                level=severity,
                                info=message,
                                request=sent_request,
                                response=response
                            )

    async def get_vulnerabilities(self, software_name: str, versions: List[str]) -> AsyncIterator[Tuple[int, str]]:
        detected_cves = set()
        for version in versions:
            for cve in self._cve_checker.get_cves(software_name.lower(), version):
                if cve["id"] in detected_cves:
                    continue

                detected_cves.add(cve["id"])
                # Get the score for the most recent CVSS standard and break
                for cvss_format in ["cvss4", "cvss3.1", "cvss3", "cvss2"]:
                    if cvss_format in cve:
                        severity = cvss_score_to_wapiti_level(cve[cvss_format])
                        message = f"{software_name} {cve['id']}: {cve['description']}"
                        yield severity, message
                        break

    async def _detect_applications(
            self,
            url: str,
            application_data: ApplicationData
    ) -> Tuple[Dict, Request, Optional[Response]]:
        detected_applications = {}
        response = None

        if self.options.get("headless", "no") != "no":
            headless_results = await self._detect_applications_headless(url)
        else:
            headless_results = {}

        # Detecting the applications for the url with and without the follow_redirects flag
        for follow_redirect in [True, False]:
            request = Request(url)

            try:
                response = await self.crawler.async_send(request, follow_redirects=follow_redirect)
            except RequestError:
                self.network_errors += 1
                continue

            wappalyzer = Wappalyzer(application_data, response, headless_results)
            detected_applications.update(wappalyzer.detect())

        return detected_applications, request, response

    async def _dump_url_content_to_file(self, url: str, file_path: str):
        request = Request(url)
        try:
            # Not the target: Wappalyzer data may be larger than the size limit of pages
            response = await self.send_to_third_party(request, max_size=0)
        except RequestError:
            self.network_errors += 1
            raise

        if response.status != 200:
            raise ValueError(f"Non-200 status code for {url}")

        if not _is_valid_json(response):
            raise ValueError(f"Invalid or empty JSON response for {url}")

        with open(file_path, 'wb') as file:
            file.write(response.bytes)

    async def _load_wapp_database(self, categories_url: str, technologies_base_url: str, groups_url: str):
        categories_file_path = os.path.join(self.user_config_dir, self.WAPP_CATEGORIES)
        groups_file_path = os.path.join(self.user_config_dir, self.WAPP_GROUPS)
        technologies_file_path = os.path.join(self.user_config_dir, self.WAPP_TECHNOLOGIES)
        technology_files_names = list(map(lambda file_name: file_name + ".json", list("_" + string.ascii_lowercase)))
        technologies = {}

        # Requesting all technologies one by one
        for technology_file_name in technology_files_names:
            technologies_file_url = technologies_base_url + technology_file_name
            headers = {}

            if self.gitlab_private_token:
                technologies_file_url = technologies_file_url + "/raw"
                headers = {"PRIVATE_TOKEN": self.gitlab_private_token}

            request = Request(technologies_file_url)

            try:
                response: Response = await self.send_to_third_party(request, headers=headers)
            except RequestError:
                self.network_errors += 1
                raise

            if response.status != 200:
                raise ValueError(f"{technologies_base_url} is not a valid URL for a wapp database")

            # Merging all technologies in one object
            if not isinstance(response.json, dict):
                raise ValueError(f"{technologies_base_url} is not a valid URL for a wapp database")
            technologies.update(response.json)

        # Saving technologies
        with open(technologies_file_path, 'w', encoding='utf-8') as file:
            json.dump(technologies, file)

        try:
            # Saving categories & groups
            await asyncio.gather(
                self._dump_url_content_to_file(categories_url, categories_file_path),
                self._dump_url_content_to_file(groups_url, groups_file_path)
            )
        except RequestError as req_error:
            logging.error("Caught a RequestError: %s", req_error)
            raise
        except ValueError as value_error:
            logging.error("Caught a ValueError: %s", value_error)
            raise

    async def _verify_wapp_database(
            self,
            categories_file_path: str,
            technologies_base_path: str,
            groups_file_path: str
    ):
        try:
            with open(categories_file_path, encoding='utf-8') as categories_file, \
                    open(technologies_base_path, encoding='utf-8') as technologies_file, \
                    open(groups_file_path, encoding='utf-8') as groups_file:
                json.load(categories_file)
                json.load(technologies_file)
                json.load(groups_file)
        except (IOError, FileNotFoundError):
            logging.warning("Problem with local wapp database.")
            logging.info("Downloading from the web...")
            await self.update_wappalyzer()

    async def _detect_applications_headless(self, url: str) -> dict:
        proxy_settings = None
        if self.crawler_configuration.proxy:
            proxy_settings = {"server": self.crawler_configuration.proxy}

        technologies_file_path = os.path.join(self.user_config_dir, self.WAPP_TECHNOLOGIES)
        final_results = {}

        try:
            with open(technologies_file_path, encoding="utf-8") as fd:
                data = json.load(fd)
        except FileNotFoundError:
            return {}

        try:
            async with async_playwright() as p:
                browser = await p.firefox.launch(
                    headless=True,
                    proxy=proxy_settings,
                    firefox_user_prefs={
                        "network.proxy.allow_hijacking_localhost": True,
                        "devtools.jsonview.enabled": False,
                    }
                )
                context = await browser.new_context(
                    ignore_https_errors=True,
                    http_credentials=self.crawler_configuration.browser_http_credentials()
                )
                page = await context.new_page()

                try:
                    await page.goto(
                        url,
                        timeout=self.crawler_configuration.timeout * 1000,
                        wait_until="domcontentloaded"
                    )
                    await page.wait_for_timeout(5000)
                    for tests in get_tests(data):
                        try:
                            results = await page.evaluate(SCRIPT, tests)
                            for software, version_and_js in results.items():
                                waiting_version = []
                                validated = False
                                for version, js in version_and_js:
                                    if js is None:
                                        continue
                                    expected_format = data[software]["js"][js]
                                    if version == "undefined":
                                        continue

                                    if not expected_format or expected_format.startswith(r"\;confidence:"):
                                        if VERSION_REGEX.match(version):
                                            # some false positives here
                                            final_results[software] = [version]
                                            break
                                        if software not in final_results:
                                            validated = True
                                            final_results[software] = []
                                    elif expected_format.startswith(r"\;version:"):
                                        final_results[software] = [expected_format.split(':')[1]]
                                    elif isinstance(version, str):
                                        if r"\;confidence:0" in expected_format:
                                            waiting_version.append(version)
                                        elif r"\;version:" in expected_format:
                                            final_results[software] = [version]
                                            break
                                    # Other cases seems to be some kind of false positives
                                if validated and waiting_version and not final_results.get(software):
                                    final_results[software] = waiting_version
                        except PlaywrightError as exception:
                            if isinstance(exception, TargetClosedError):
                                break
                            logging.exception(exception)
                            continue
                finally:
                    await browser.close()

        except (PlaywrightError, FileNotFoundError, asyncio.TimeoutError) as exception:
            if isinstance(exception, TargetClosedError):
                return {}

            # Playwright browser may be missing, etc
            logging.warning(
                "Could not run headless browser. "
                "Make sure playwright is installed (`pip install playwright`) "
                "and browsers are installed (`playwright install`)."
            )

        return final_results

    async def get_nvd_release_data(self) -> dict:
        if self._nvd_release_data is not None:
            return self._nvd_release_data

        release_url = "https://api.github.com/repos/wapiti-scanner/nvd-web-cves/releases/latest"

        # Create and send the request to get the latest release
        release_request = Request(release_url)
        release_response = await self.send_to_third_party(release_request)
        # An error page of the API, or no JSON object at all: no asset will be found
        self._nvd_release_data = {"assets": valid_release_assets(release_response.json)}
        return self._nvd_release_data

    async def download_latest_release_asset(self, software_name: str, dest_folder: str, refresh: bool = False) -> bool:
        """Download the CVE data of a software. A valid existing file is kept, unless refresh is set.

        Returns False if the download was needed and failed."""
        # Ensure the destination folder exists
        os.makedirs(os.path.join(dest_folder, CVE_DIRECTORY), exist_ok=True)
        file_name = software_name.lower().replace(".", "").replace("-", "") + ".json.xz"
        file_path = os.path.join(dest_folder, CVE_DIRECTORY, file_name)
        # Previous versions saved error pages as CVE data
        if not refresh and _is_valid_cve_file(file_path):
            return True

        log_blue(f"Downloading CVE data for {software_name}")

        try:
            # The response is cached as we don't want to repeat the same query for each received software name
            latest_release = await self.get_nvd_release_data()
        except RequestError as exception:
            logging.error("Could not fetch wapiti-scanner/nvd-web-cves CVE index for %s: %s", software_name, exception)
            return False

        # Find the asset related to the software_name
        asset = next((a for a in latest_release.get("assets", []) if file_name in a["name"]), None)
        if asset is None:
            logging.error("No CVE data found for %s on wapiti-scanner/nvd-web-cves", software_name)
            return False

        # Download the asset
        download_url = asset["browser_download_url"]
        download_request = Request(download_url)
        try:
            # Not the target: GitHub release assets redirect to another host
            download_response = await self.send_to_third_party(
                download_request, follow_redirects=True, allow_offsite_redirects=True, max_size=0
            )
        except RequestError as exception:
            logging.error("Could not fetch CVE data for %s: %s", software_name, exception)
            return False

        if download_response.status != 200 or not _is_valid_cve_data(download_response.bytes):
            logging.error(
                "Invalid CVE data received for %s (HTTP status %s)", software_name, download_response.status
            )
            return False

        # Written next to the file then renamed, so that a failed write doesn't leave truncated data
        with open(file_path + ".tmp", "wb") as file:
            file.write(download_response.bytes)
        os.replace(file_path + ".tmp", file_path)

        return True
