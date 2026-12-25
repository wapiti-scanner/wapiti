#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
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
import os
import re
import time
import warnings
from typing import Set, Dict, Any, Union, List
from collections import defaultdict
from itertools import product

import regex
import soupsieve
from soupsieve.util import SelectorSyntaxError

from wapitiCore.main.log import logging
from wapitiCore.net.crawler import Response
from wapitiCore.parsers.html_parser import Html


# The time some patterns of the database need explodes on contents made for that: a few KB are enough to block a scan.
# Limits in seconds, for a single search, then for all the applications on a page: patterns of the elements around the
# HTML code (headers, scripts...), patterns of the HTML code, CSS selectors. The selectors need several minutes on
# ordinary pages of 2 MB.
SEARCH_TIMEOUT = 1.0
ELEMENTS_TIMEOUT = 60.0
HTML_TIMEOUT = 60.0
SELECTORS_TIMEOUT = 300.0


class ApplicationDataException(Exception):
    """Raised when application data file is not properly formatted"""

    def __init__(self, message):
        message = "Application data file is not properly formatted : " + message
        super().__init__(message)


class ApplicationData:
    """
    Store application database.
    For instance https://raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/master/src/technologies/.
    """

    def __init__(self, categories_file_path=None, groups_file_path=None, technologies_file_path=None):
        """
        Initialize a new ApplicationData object.
        """
        base_dir = os.path.join(os.getenv("HOME") or os.getenv("USERPROFILE") or "/home", ".wapiti")
        default_categories_file_path = os.path.join(base_dir, "wappalyzer", "data/categories.json")
        default_groups_file_path = os.path.join(base_dir, "wappalyzer", "data/groups.json")
        default_technologies_file_path = os.path.join(base_dir, "wappalyzer", "data/technologies.json")

        try:
            with open(categories_file_path or default_categories_file_path, 'r', encoding='utf-8') as categories_file:
                self.categories = json.load(categories_file)
        except json.JSONDecodeError as exc:
            raise ApplicationDataException(f"categories file is not valid JSON: {exc}") from exc

        if not isinstance(self.categories, dict):
            raise ApplicationDataException("categories file does not contain a JSON object")

        try:
            with open(groups_file_path or default_groups_file_path, 'r', encoding='utf-8') as groups_file:
                self.groups = json.load(groups_file)
        except json.JSONDecodeError as exc:
            raise ApplicationDataException(f"groups file is not valid JSON: {exc}") from exc

        if not isinstance(self.groups, dict):
            raise ApplicationDataException("groups file does not contain a JSON object")

        try:
            technologies_path = technologies_file_path or default_technologies_file_path
            with open(technologies_path, 'r', encoding='utf-8') as technologies_file:
                self.applications = json.load(technologies_file)
        except json.JSONDecodeError as exc:
            raise ApplicationDataException(f"technologies file is not valid JSON: {exc}") from exc

        if not isinstance(self.applications, dict):
            raise ApplicationDataException("technologies file does not contain a JSON object")

        self.normalize_applications()

        # Ignore regex parsing warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.normalize_application_regex()

        self.normalize_categories()
        self.normalize_groups()

    def normalize_applications(self):
        """
        Ensure that each needed field is at least an empty element
        """
        for application_name in self.applications:

            for list_field in ["url", "cats", "html", "implies", "scriptSrc"]:
                if list_field not in self.applications[application_name]:
                    # Complete with empty elements if not already present
                    self.applications[application_name][list_field] = []
                elif not isinstance(self.applications[application_name][list_field], list):
                    # Ensure to not iterate on a string value
                    self.applications[application_name][list_field] = [self.applications[application_name][list_field]]

            for dict_field in ["meta", "cookies", "headers", "dom"]:
                if dict_field not in self.applications[application_name]:
                    # Complete with empty elements if not already present
                    self.applications[application_name][dict_field] = {}
                # To deal with dom
                elif dict_field == "dom" and not isinstance(self.applications[application_name][dict_field], dict):
                    temp_dict = {}
                    dom = self.applications[application_name][dict_field]
                    if isinstance(dom, str):
                        temp_dict.update({dom: ""})
                    elif isinstance(dom, list):
                        for selector in dom:
                            temp_dict.update({selector: ""})
                    self.applications[application_name][dict_field] = temp_dict

                elif not isinstance(self.applications[application_name][dict_field], dict):
                    # Raise an exception if the provided field is not a dict
                    raise ApplicationDataException(
                        f"{dict_field} is not a dict in {self.applications[application_name]}"
                    )

                # Ensure keys are lowercase, except CSS selectors: the case matters in classes, ids and attribute values
                if dict_field != "dom":
                    dict_items = self.applications[application_name][dict_field].items()
                    self.applications[application_name][dict_field] = {
                        key.lower(): value for (key, value) in dict_items
                    }

            for string_field in ["icon", "website", "cpe"]:
                if string_field not in self.applications[application_name]:
                    # Complete with empty elements if not already present
                    self.applications[application_name][string_field] = ""
                elif not isinstance(self.applications[application_name][string_field], str):
                    # Ensure to not evaluate a list or dict
                    self.applications[application_name][string_field] = str(
                        self.applications[application_name][string_field])

    def normalize_categories(self):
        """
        Ensure that at least each needed field exists
        """
        for category in self.categories:
            for field in ["name"]:
                if field not in self.categories[category]:
                    raise ApplicationDataException(f"{field} field is not in {self.categories[category]}")

    def normalize_groups(self):
        """
        Ensure that at least each needed field exists
        """
        for group in self.groups:
            for field in ["name"]:
                if field not in self.groups[group]:
                    raise ApplicationDataException(f"{field} field is not in {self.groups[group]}")

    def normalize_application_regex(self):
        """
        Format application regex provided in interesting fields
        """
        for application_name in self.applications:

            for list_field in ["url", "html", "implies", "scriptSrc"]:
                self.applications[application_name][list_field] = [
                    self.normalize_regex(pattern) for pattern in self.applications[application_name][list_field]
                ]

            for dict_field in ["meta", "cookies", "headers"]:
                for (key, patterns) in self.applications[application_name][dict_field].items():
                    # Sometimes key is provided but pattern is empty
                    # However looking for key seems to be interesting
                    if patterns == "":
                        patterns = key

                    # {meta: {generator: "abc"}} --> {meta: {generator: ["abc"]}}
                    if not isinstance(patterns, list):
                        self.applications[application_name][dict_field][key] = [patterns]

                    for i, pattern in enumerate(self.applications[application_name][dict_field][key]):
                        self.applications[application_name][dict_field][key][i] = self.normalize_regex(pattern)

            # Format each dom of applications
            tmp_dom = []
            for (key, patterns) in self.applications[application_name]["dom"].items():
                tmp_dom.append(self.normalize_application_regex_dom({key:patterns}))
            self.applications[application_name]["dom"] = tmp_dom

    @staticmethod
    def normalize_application_regex_dom(dom : dict) -> dict:
        """
        Convert the result of wappalyzer to a generic format used by Wapiti.
        The goal is to match with the css selector if we don't have a regex.
        In that case we set an empty value else we put the regex.

        The list contains only one item same as the idct contains only one key to fit with the wapiti format.
        ex input of the function :
            {"link[href*='/wp-content/plugins/wp-statistics/']": ''}
            {'[data-block-key]': {'attributes': {'data-block-key': '[a-z0-9]{5}'}}}

        ex output :
            {"link[href*='/wp-content/plugins/wp-statistics/']": {'exists': ''}}
            {'[data-block-key]': {'attributes': {'data-block-key': '[a-z0-9]{5}'}}}
        """
        css_selector = list(dom.keys())[0]
        value = dom[css_selector]
        if value == "":
            return {css_selector : {"exists": ""}}
        return dom

    @staticmethod
    def normalize_regex(pattern: str):
        """
        Return a dict containing version regex and application regex extracted from pattern string and compiled regex
        """
        regex_params = {}
        pattern = pattern.split("\\;")
        for i, expression in enumerate(pattern):
            if i == 0:
                regex_params["application_pattern"] = expression
                try:
                    regex_params['regex'] = regex.compile(expression, regex.I)
                except regex.error as err:
                    logging.debug("Caught '%s' while compiling regex `%s`", err, expression)
                    # regex that never matches:
                    # http://stackoverflow.com/a/1845097/413622
                    regex_params['regex'] = regex.compile(r'(?!x)x')
            else:
                splitted_param_pattern = expression.split(':')
                if len(splitted_param_pattern) > 1:
                    param = splitted_param_pattern.pop(0)
                    regex_params[param] = ':'.join(splitted_param_pattern)
        return regex_params

    def get_categories(self):
        """Provide normalized ApplicationData categories"""
        return self.categories

    def get_applications(self):
        """Provide normalized ApplicationData applications"""
        return self.applications

    def get_groups(self):
        """Provide normalized ApplicationData groups"""
        return self.groups


def with_categories(func):
    """
    Return a list of applications with their categories and the versions that can be detected on web content.
    """
    def wrapper_func(self):
        versioned_applications = func(self)
        versioned_and_categorised_applications = versioned_applications

        for application_name in versioned_applications:
            versioned_and_categorised_applications[application_name]["name"] = application_name
            category_names = self.get_categories(application_name)
            versioned_and_categorised_applications[application_name]["categories"] = category_names

        return versioned_and_categorised_applications

    return wrapper_func


def with_groups(func):
    """
    Return a list of applications with their categories, their versions & theirs groups
    that can be detected on web content.
    """
    def wrapper_func(self):
        versioned_and_categorised_applications = func(self)
        applications = versioned_and_categorised_applications

        for application_name in versioned_and_categorised_applications:
            group_names = self.get_groups(application_name)
            # Set the group & prevent group duplicates
            applications[application_name]["groups"] = list(dict.fromkeys(group_names))

        return applications

    return wrapper_func


class LimitedSearch:
    """Runs the patterns of the database with a time limit. A search that takes too long finds nothing."""

    def __init__(self):
        self._deadline = 0.0
        self.skipped = 0

    def restart(self, timeout: float):
        self._deadline = time.monotonic() + timeout

    @property
    def expired(self) -> bool:
        return time.monotonic() >= self._deadline

    def _run(self, method, content: str, default):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            return default
        try:
            return method(content, timeout=min(SEARCH_TIMEOUT, remaining))
        except TimeoutError:
            if remaining > SEARCH_TIMEOUT:
                self.skipped += 1
            return default

    def search(self, pattern, content: str) -> bool:
        return self._run(pattern.search, content, None) is not None

    def findall(self, pattern, content: str) -> list:
        return self._run(pattern.findall, content, [])


def extract_version(regex_params: Dict[str, Any], content: str, limited: LimitedSearch) -> Set[str]:
    """
    Add a new detected version of application.
    """
    versions = set()
    if 'version' in regex_params:
        found_occurrences = limited.findall(regex_params['regex'], content)
        for occurrence in found_occurrences:
            version_pattern = regex_params['version']

            # Ensure to not iterate on a string value
            if isinstance(occurrence, str):
                occurrence = [occurrence]
            for i, match in enumerate(occurrence):
                # Parse ternary operator : version:\\1?\\1:\\2
                ternary = re.search(re.compile('\\\\' + str(i + 1) + '\\?([^:]+):(.*)$', re.I), version_pattern)
                if (ternary and len(ternary.groups()) == 2
                        and ternary.group(1) is not None
                        and ternary.group(2) is not None):
                    ternary_match = ternary.group(1) if match != '' else ternary.group(2)
                    version_pattern = version_pattern.replace(ternary.group(0), ternary_match)

                # Replace back references
                version_pattern = version_pattern.replace('\\' + str(i + 1), match)

            if version_pattern != '':
                versions.add(version_pattern)

    return versions


def detect_versions_normalize_list(rules: list, contents: Union[str, List[str]], limited: LimitedSearch) -> Set[str]:
    """
    Determine whether the content matches the application regex
    Add a new version of application if the content matches
    """

    versions = set()
    for regex_params in rules:
        # Ensure to not iterate on a string value
        if isinstance(contents, str):
            contents = [contents]
        for content in contents:
            if limited.search(regex_params['regex'], content):
                # Use that special string to show we detected the app once but not necessarily a version
                versions.add("__detected__")
                versions.update(extract_version(regex_params, content, limited))

    return versions


def detect_versions_normalize_dict(rules: dict, contents, limited: LimitedSearch) -> Set[str]:
    """
    Determine whether the content matches the application regex
    Add a new version of application if the content matches
    """
    versions = set()
    lowercase_keys_content = {key.lower(): value for key, value in contents.items()}
    for (key, regex_params_list) in rules.items():
        # If the key is in lowercase, we erase 'contents' by its lowercased-key version
        if (key in contents) or (key in (contents := lowercase_keys_content)):
            # regex_params_list is a list of dict : [{"application_pattern": "..", "regex": "regex.compile(..)"}, ...]
            for regex_param in regex_params_list:
                for content_value in contents[key]:
                    # If the regex fails, it can be due to the fact that we are looking for the key instead
                    # The value can be set to the key so we compare
                    if limited.search(regex_param['regex'], content_value) or\
                       regex_param['application_pattern'] == key.lower():
                        # Use that special string to show we detected the app once but not necessarily a version
                        versions.add("__detected__")
                        versions.update(extract_version(regex_param, content_value, limited))
    return versions


class Wappalyzer:
    """
    Python Wappalyzer driver.
    """

    def __init__(self, application_data: ApplicationData, web_content: Response, js: dict):
        """
        Initialize a new Wappalyzer object.
        """
        self.applications = application_data.get_applications()
        self.categories = application_data.get_categories()
        self.groups = application_data.get_groups()

        self._url = web_content.url
        self._html_code = web_content.content
        # Copy some values to make sure they aren't processed more than once
        self.html = Html(self._html_code, self._url)
        self._scripts = self.html.scripts[:]
        self._js = js
        self._limited = LimitedSearch()
        # dict(web_content.headers)->{"Server":"Nginx, Apache, Redis" ...}
        # With the workaround below ->{"Server":["Nginx", "Apache", "Redis"] ...}
        # Way better for processing instead of splitting on " ,"
        self._headers = defaultdict(list)
        for attribute, value in web_content.headers.multi_items():
            self._headers[attribute].append(value)
        # Same with meta tags
        self._metas = defaultdict(list)
        for attribute, value in self.html.multi_meta:
            self._metas[attribute].append(value)
        # Same with cookies: several cookies may share a name (other path or domain), cookies.items() would raise
        self._cookies = defaultdict(list)
        for cookie in web_content.cookies.jar:
            self._cookies[cookie.name].append(cookie.value)

        # Get cookies from the request headers (sent cookies)
        if web_content._response.request is not None:
            sent_cookie_header = web_content._response.request.headers.get("cookie")
            if sent_cookie_header:
                for part in sent_cookie_header.split(";"):
                    part = part.strip()
                    if "=" in part:
                        key, value = part.split("=", 1)
                        self._cookies.setdefault(key, []).append(value)

    def _detect_element(self, element: str, application: dict) -> Set[str]:
        """Apply the rules of an application on a single element of the response"""
        if element == "dom":
            return self.detect_versions_normalize_dom(application)
        if element in ("cookies", "headers", "meta"):
            contents = {"cookies": self._cookies, "headers": self._headers, "meta": self._metas}[element]
            return detect_versions_normalize_dict(application[element], contents, self._limited)
        contents = {"url": self._url, "html": self._html_code, "scriptSrc": self._scripts}[element]
        return detect_versions_normalize_list(application[element], contents, self._limited)

    def _find_applications(self) -> Dict[str, Set[str]]:
        """Return the versions found for each application, within the time limits"""
        found = {application_name: set() for application_name in self.applications}
        interrupted = False
        # Each element is checked for every application before the next one: a page made to exhaust the time can't hide
        # what the headers tell. The HTML code has its own limit, as a page may have thousands of scripts.
        for timeout, elements in (
                (ELEMENTS_TIMEOUT, ("url", "cookies", "headers", "meta", "scriptSrc")),
                (HTML_TIMEOUT, ("html",)),
                (SELECTORS_TIMEOUT, ("dom",)),
        ):
            self._limited.restart(timeout)
            for element, (application_name, application) in product(elements, self.applications.items()):
                if self._limited.expired:
                    interrupted = True
                    break
                found[application_name].update(self._detect_element(element, application))
            interrupted = interrupted or self._limited.expired

        if interrupted:
            logging.warning("Fingerprinting of %s took too long: some technologies may be missing", self._url)
        if self._limited.skipped:
            logging.warning("Fingerprinting patterns skipped on %s, too slow: %d", self._url, self._limited.skipped)
        return found

    def detect_versions_normalize_dom(self, application: dict) -> Set[str]:
        versions = set()
        soup = self.html.soup
        for dom_raw in application["dom"]:
            for css_selector, value in dom_raw.items():
                if self._limited.expired:
                    return versions
                self.check_dom_attribute(soup, versions, css_selector, value)
        return versions

    def _select(self, soup, css_selector: str) -> list:
        """Return the tags matching the selector, or those found so far when the time is over"""
        # Spaces and ~ are combinators, unless they are in an attribute or around another separator. Pseudo-classes such
        # as :has() or :nth-child() look at other tags too.
        combinators = re.sub(r"\[[^]]*]|\s*[>+,]\s*", "", css_selector.strip())
        if not re.search(r"[\s~:]", combinators):
            return soup.select(css_selector)

        # The time they need is quadratic (each tag is compared to all its ancestors or siblings) and select() can't be
        # interrupted
        pattern = soupsieve.compile(css_selector)
        match = []
        for tag in soup.find_all(True):
            if self._limited.expired:
                break
            if pattern.match(tag):
                match.append(tag)
        return match

    def check_dom_attribute(self, soup, versions : set, css_selector, value):
        try:
            match = self._select(soup, css_selector)
        except SelectorSyntaxError as err:
            logging.debug("Caught '%s' while selecting css selector `%s`", err, css_selector)
            return

        for attribute, data in value.items():
            if attribute == "exists":
                self.check_dom_attribute_exists(match, versions)
            elif attribute == "text":
                self.check_dom_attribute_text(match, versions, data)

            elif attribute == "attributes":
                self.check_dom_attribute_others(match, versions, data)

    @staticmethod
    def check_dom_attribute_exists(match, versions : set):
        # if attribute is "exists" we just want to match with the css selector
        if match:
            versions.add("__detected__")

    def check_dom_attribute_text(self, match, versions: set, data):
        # if data is empty you just want to match with the css selector and check if the attribute exist
        if data == "":
            for match_html in match:
                if self._limited.expired:
                    return
                if match_html.getText():
                    versions.add("__detected__")
        # Else we have to get value inside the attribute and it must match with the regex
        else:
            regex_params = ApplicationData.normalize_regex(data)
            for match_html in match:
                # Reading the text of nested tags is quadratic
                if self._limited.expired:
                    return
                match_html_text = match_html.getText()
                if match_html_text and self._limited.search(regex_params["regex"], str(match_html_text)):
                    versions.add("__detected__")
                    versions.update(extract_version(regex_params, str(match_html_text), self._limited))

    def check_dom_attribute_others(self, match, versions: set, data):
        for attribute, value  in data.items():
            # if data is empty you just want to match with the css selector and check if the attribute exist
            if value == "":
                for match_html in match:
                    if match_html.get(attribute):
                        versions.add("__detected__")
            # Else we have to get value inside the attribute and it must match with the regex
            else:
                regex_params = ApplicationData.normalize_regex(value)
                for match_html in match:
                    if self._limited.expired:
                        return
                    if attribute == "text":
                        match_html_text = match_html.getText()
                    else:
                        match_html_text = match_html.get(attribute)
                    if match_html_text and self._limited.search(regex_params["regex"], str(match_html_text)):
                        versions.add("__detected__")
                        versions.update(extract_version(regex_params, str(match_html_text), self._limited))

    def get_rec_implied_applications(self, detected_applications: Set[str]) -> set:
        """
        Return the set of applications implied by the already detected applications.
        """

        init_implied_applications = self.get_implied_applications(detected_applications)
        final_implied_applications = set()

        while not final_implied_applications.issuperset(init_implied_applications):
            final_implied_applications.update(init_implied_applications)
            init_implied_applications = self.get_implied_applications(final_implied_applications)

        return final_implied_applications

    def get_implied_applications(self, applications: Set[str]):
        """Look for implied applications"""
        final_implied_applications = set()

        for application_name in applications:
            implied_applications = self.applications[application_name]['implies']

            for regex_params in implied_applications:
                final_implied_applications.update({regex_params['application_pattern']})
        return final_implied_applications

    def get_categories(self, application_name: str):
        """
        Returns a list of the categories for a name of application.
        """
        category_numbers = self.applications.get(application_name, {}).get("cats", [])
        category_names = [
            self.categories.get(str(category_number), "").get("name", "")
            for category_number in category_numbers
        ]

        return category_names

    def get_groups(self, application_name: str):
        """
        Returns a list of the groups for a name of application.
        """
        category_numbers = self.applications.get(application_name, {}).get("cats", [])
        application_group = []

        for application_category in category_numbers:
            groups_numbers = self.categories.get(str(application_category), {}).get("groups", [])
            application_group += [
                self.groups.get(str(group_number), "").get("name", "")
                for group_number in groups_numbers
            ]

        return application_group

    @with_groups
    @with_categories
    # @with_versions
    def detect(self) -> dict:
        """
        Return a set of applications that can be detected on web content.
        """
        detected_applications_names = set()
        applications = self.applications
        detected_versions = {}
        self._limited = LimitedSearch()

        # Try to detect some applications
        for application_name, versions in self._find_applications().items():
            if versions:
                versions.remove("__detected__")
                detected_versions[application_name] = {
                    "name": application_name, "versions": list(versions),
                    "cpe": applications.get(application_name).get("cpe", "")
                }
                detected_applications_names.add(application_name)

        for application_name, versions in self._js.items():
            detected_applications_names.add(application_name)
            if application_name not in detected_versions:
                detected_versions[application_name] = {
                    "name": application_name, "versions": [],
                    "cpe": applications.get(application_name).get("cpe", "")
                }

            uniq_versions = set(detected_versions[application_name]["versions"])
            uniq_versions.update(versions)
            detected_versions[application_name] = {
                "name": application_name, "versions": list(uniq_versions),
                "cpe": applications.get(application_name).get("cpe", "")
            }
        # Add implied applications
        for application_name in self.get_rec_implied_applications(detected_applications_names):
            # If we found it in another way, don't overwrite!
            if application_name not in detected_versions:
                detected_versions[application_name] = {
                    "name": application_name, "versions": [],
                    "cpe": applications.get(application_name).get("cpe", "")
                }
        return detected_versions
