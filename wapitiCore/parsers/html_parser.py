#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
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
# Standard libraries
import re
import warnings
from functools import lru_cache
from urllib.parse import urlunparse
from typing import Iterator, List, Optional, Dict, Set, Tuple, Union, Any

from bs4 import BeautifulSoup, ParserRejectedMarkup, XMLParsedAsHTMLWarning
from bs4.element import Comment, Doctype, Tag
from tld import get_fld
from tld.exceptions import TldBadUrl, TldDomainNotFound

# Internal libraries
from wapitiCore import parser_name
from wapitiCore.net import Request, make_absolute
from wapitiCore.net.web import urlparse
from wapitiCore.parsers.javascript import extract_js_redirections

DISCONNECT_REGEX = r'(?i)((log|sign)\s?(out|off)|disconnect|déconnexion)'
# The only encodings a browser submits a form with, any other enctype value falls back to the first one
FORM_ENCTYPES = ("application/x-www-form-urlencoded", "multipart/form-data", "text/plain")
FORM_CONTROLS = ("button", "input", "select", "textarea")
CONNECT_ERROR_REGEX = r'(invalid|'\
                      r'authentication failed|'\
                      r'denied|'\
                      r'incorrect|'\
                      r'failed|'\
                      r'not found|'\
                      r'expired|'\
                      r'try again|'\
                      r'captcha|'\
                      r'two-factors|'\
                      r'verify your email|'\
                      r'erreur)'


# Time, then url= which is optional, then the URL, optionally quoted. Anything after a closing quote is not part of it.
META_REFRESH_TIME = re.compile(r"[\t\n\f\r ]*[0-9.]+(?=[;,\t\n\f\r ])[\t\n\f\r ]*[;,]?[\t\n\f\r ]*")
META_REFRESH_URL = re.compile(
    r"""(?:url\s*=\s*)?(?:"(?P<dq>[^"]*)"?|'(?P<sq>[^']*)'?|(?P<bare>.*))""",
    flags=re.I | re.S,
)

# A URL of a srcset attribute, commas included, and the descriptors after it: they end at a comma outside parentheses
SRCSET_URL = re.compile(r"[^\t\n\f\r ,][^\t\n\f\r ]*")
SRCSET_DESCRIPTORS = re.compile(r"(?:[^(,]|\([^)]*\)?)*")


def split_srcset(srcset: str) -> Iterator[str]:
    """The URLs of a srcset attribute. As in browsers, only the commas at the end of a URL are not part of it.

    https://html.spec.whatwg.org/multipage/images.html#parsing-a-srcset-attribute
    """
    match = SRCSET_URL.search(srcset)
    while match:
        url, position = match.group(), match.end()
        if url.endswith(","):
            url = url.rstrip(",")
        else:
            position = SRCSET_DESCRIPTORS.match(srcset, position).end()
        yield url
        match = SRCSET_URL.search(srcset, position)


def not_empty(original_function):
    def wrapped(*args, **kwargs):
        generator = original_function(*args, **kwargs)
        for value in generator:
            if value:
                yield value
    return wrapped


AUTOFILL_VALUES = {
    "button_submit": "",
    "checkbox": "default",
    "color": "#bada55",
    "date": "2023-03-03",
    "datetime": "2023-03-03T20:35:34.32",
    "datetime-local": "2023-03-03T22:41",
    "email": "wapiti2021@mailinator.com",
    "file": ("pix.gif", b"GIF89a", "image/gif"),
    "hidden": "default",
    "image": "1",
    "month": "2023-03",
    "number": "1337",
    "password": "Letm3in_",  # 8 characters with uppercase, digit and special char for common rules
    "radio": "on",
    "range": "37",
    "search": "default",
    "submit": "submit",
    "tel": "0606060606",
    "text": "default",
    "textarea": "Hi there!",
    "time": "13:37",
    "url": "https://wapiti-scanner.github.io/",
    "username": "alice",
    "week": "2019-W24"
}

# Field types that we should always fill
NON_EMPTY_FIELD_TYPES = (
    "color",  # browsers send them with default value #000000 no matter what
    "range",  # browsers send a value in the middle of the range
    # bellow we consider that if they are present they are meant to be filled
    "date", "datetime", "datetime-local", "month", "time", "week",
)


# def is_required(field: "HtmlFormField") -> bool:
#     """
#     Returns True if the given HtmlFormField should be filled based on its attributes or tag_type.
#     """
#     if "required" in field.attributes:
#         return True
#
#     # For text-like fields, and also select/textarea, they are often considered "required"
#     # in a sense that they should be filled even if not explicitly marked 'required'.
#     if field.tag_type in NON_EMPTY_FIELD_TYPES or field.tag_type in {"select", "textarea"}:
#         return True
#
#     return False


def get_input_field_value(field: "HtmlFormField") -> Any:
    """
    Determines the final value to send for an HtmlFormField, applying autofill logic if enabled.
    This function centralizes the value selection logic.
    Returns: The value (str, tuple for file, or empty string).
    """
    if field.tag_type in {"reset", "button"} or not field.name:
        # Those input types doesn't send any value so let's ignore them
        return None

    if field.tag_type in ('radio', 'select'):
        chosen_option_value = "on" if field.tag_type == "radio" else None
        if field.value and isinstance(field.value, list):
            chosen_option_value = field.value[0]

        return chosen_option_value

    if field.value and isinstance(field.value, str):
        return field.value

    result = AUTOFILL_VALUES.get(field.tag_type, "default")
    if not field.value:
        input_name = field.name.lower()
        if field.tag_type == "text":
            if "mail" in input_name:
                result = AUTOFILL_VALUES.get("email", "")
            if "pass" in input_name or "pwd" in input_name:
                result = AUTOFILL_VALUES.get("password", "")
            if "user" in input_name or "login" in input_name:
                result = AUTOFILL_VALUES.get("username", "")

    return result


class HtmlFormField:
    """Represents a single HTML form field."""
    def __init__(self, name: str, tag_type: str, value: Optional[Union[str, list]], attributes: Dict[str, str]):
        self.name = name
        self.tag_type = tag_type
        self.value = value
        self.attributes = attributes # All original HTML attributes

    def __repr__(self):
        if self.value is None:
            display_value = "<undefined>"
        elif isinstance(self.value, str):
            display_value = self.value
            if len(self.value) > 30:
                display_value = display_value + "..."
        elif isinstance(self.value, list):
            display_value = self.value[0] if self.value else "<undefined>"
        else:
            display_value = self.value

        return f"HtmlFormField(name='{self.name}', type='{self.tag_type}', value='{display_value}')"


def form_enctype(enctype: Optional[str], method: str) -> str:
    """Encoding a browser would submit the form with, given its enctype attribute and its method.

    A GET form has no body. A POST form whose enctype is missing or unknown (application/json for instance)
    is sent urlencoded: sending it under its declared Content-Type would not be what the site receives.
    """
    if method == "GET":
        return ""
    enctype = (enctype or "").strip().lower()
    return enctype if enctype in FORM_ENCTYPES else FORM_ENCTYPES[0]


def with_attribute(tags: List[Tag], name: str, attribute: str) -> List[Tag]:
    """The tags having this name and this attribute, whatever its value."""
    return [tag for tag in tags if tag.name == name and attribute in tag.attrs]


def get_option_value(option: Tag) -> str:
    """Value a browser submits for an <option>: its value attribute, else its text with whitespace collapsed."""
    value = option.get("value")
    if value is None:
        # Only its own strings: the parser nests the options whose closing tag is omitted
        text = "".join(
            string for string in option.find_all(string=True, recursive=False) if not isinstance(string, Comment)
        )
        value = re.sub(r"[\t\n\f\r ]+", " ", text).strip(" ")
    return value


def select_fields(select: Tag) -> List["HtmlFormField"]:
    """Fields a browser submits for a <select>: one per selected option of a multiple select."""
    all_values = []
    selected_values = []
    for option in select.find_all("option"):
        if "disabled" in option.attrs and "value" not in option.attrs:
            # Browsers never submit it: often a placeholder such as "Choose..."
            continue

        value = get_option_value(option)
        if "selected" in option.attrs:
            selected_values.append(value)
        else:
            all_values.append(value)

    if "multiple" in select.attrs and selected_values:
        # Keeping only one of them would leave the other values unattacked.
        values = [[selected_value] for selected_value in selected_values]
    else:
        all_values = all_values[::-1]
        if selected_values:
            all_values.insert(0, selected_values[-1])
        values = [all_values]

    return [
        HtmlFormField(name=select["name"], tag_type="select", value=value, attributes=select.attrs or {})
        for value in values
    ]


def is_disabled_option(option: Tag) -> bool:
    """Tell if an <option> is disabled, by itself or by its <optgroup>."""
    group = option.find_parent("optgroup")
    return "disabled" in option.attrs or (group is not None and "disabled" in group.attrs)


def login_form_values(tag: Tag, checked_radios: Set[str]) -> List[str]:
    """Values a browser submits for an <input> or a <select> of a login form.

    The checkboxes ("remember me") and the groups of radio buttons are sent even if the page leaves them unchecked.
    When the selected option of a <select> is disabled, a browser sends nothing for it but the first enabled option is
    sent here, as the application probably needs a value.
    """
    if tag.name == "input":
        input_type = tag.get("type", "").lower()
        if input_type == "radio" and tag["name"] in checked_radios and "checked" not in tag.attrs:
            return []
        return [tag.get("value", "on" if input_type in ("checkbox", "radio") else "")]

    options = [option for option in tag.find_all("option") if not is_disabled_option(option)]
    selected = [option for option in options if "selected" in option.attrs]
    if "multiple" not in tag.attrs:
        selected = selected[-1:] or options[:1]
    return [get_option_value(option) for option in selected]


def is_submit_button(tag: Tag) -> bool:
    """Tell if the tag is a button submitting the form which holds it."""
    if tag.name == "button":
        # A missing or unknown type is "submit"
        return tag.get("type", "").lower() not in ("button", "reset")
    return tag.name == "input" and tag.get("type", "").lower() in ("submit", "image")


class HtmlForm:
    """Represents an HTML form element (<form> tag)."""
    def __init__(self,
                 action: str,
                 method: str,
                 enctype: str,
                 url: str, # The URL of the page where the form was found
                 fields: List[HtmlFormField],
                 form_actions: Set[str] = None): # For formaction attributes on buttons/inputs
        self.action = action
        self.method = method
        self.enctype = enctype
        self.url = url # The URL of the page where this form was found (for referer)
        self.fields = fields
        self.form_actions = form_actions if form_actions is not None else set()

    def __repr__(self):
        return f"HtmlForm(action='{self.action}', method='{self.method}', fields={len(self.fields)})"

    def _build_request_params(self, final_field_values: List[Tuple[HtmlFormField, Any]]) -> Tuple[
        List[List[str]], List[List[Any]], List[List[Any]]]:
        """
        Helper to build GET, POST, and file parameters for a request
        using the values determined by final_field_values, a list of (field, value) pairs.
        Autofill logic is NOT applied here; it's assumed final_field_values contains the desired values.
        Returns: (get_params, post_params, file_params)
        """
        get_params = []
        post_params = []
        file_params = []

        for field, value_to_send in final_field_values:
            if field.tag_type == "file":
                if self.method == "POST" and "multipart" in self.enctype:
                    file_params.append(
                        [field.name, value_to_send])  # value_to_send should be (filename, content, mimetype) tuple
                else:  # Files sent via GET or POST application/x-www-form-urlencoded
                    # For GET/urlencoded, only send the filename string from the tuple
                    filename = value_to_send[0] if isinstance(value_to_send, tuple) else value_to_send
                    if self.method == "GET":
                        get_params.append([field.name, filename])
                    else:
                        post_params.append([field.name, filename])
            elif self.method == "GET":
                get_params.append([field.name, value_to_send])
            else:  # POST
                post_params.append([field.name, value_to_send])

        return get_params, post_params, file_params

    def to_requests(self) -> List[Request]:
        """
        Converts the HtmlForm into a list of Wapiti Request objects,
        applying autofill logic via get_input_field_value.
        """
        all_requests: List[Request] = []
        seen_request_fingerprints: Set[Tuple] = set()

        # Collect all unique target URLs from the form's action and any formaction attributes
        target_urls: Set[str] = {self.action}
        for fa_url in self.form_actions:
            target_urls.add(fa_url if fa_url else self.action)
        # An action that cannot be requested (javascript:, mailto:, malformed port...) is resolved to ""
        target_urls.discard("")

        # The value chosen for each field: several fields may share a name (tags[], checkbox doubled by a hidden one)
        final_field_values: List[Tuple[HtmlFormField, Any]] = []

        for field in self.fields:
            value_to_use = get_input_field_value(field)
            if value_to_use is None:
                continue

            final_field_values.append((field, value_to_use))

        if not final_field_values:
            # Form without fields or for example just a `type=button` field with JS event
            return []

        # Now populate the param lists based on final_field_values using the helper
        autofilled_get_params, autofilled_post_params, autofilled_file_params = self._build_request_params(
            final_field_values)

        for url in target_urls:
            req = Request(
                url,
                method=self.method,
                get_params=autofilled_get_params,
                post_params=autofilled_post_params,
                file_params=autofilled_file_params,
                encoding="utf-8",
                referer=self.url,
                enctype=self.enctype
            )

            fp_get = frozenset(tuple(x) for x in req.get_params)
            fp_post = frozenset(tuple(x) for x in req.post_params)
            fp_file = frozenset(tuple(x) for x in req.file_params)

            fingerprint = (req.url, req.method, fp_get, fp_post, fp_file)

            if fingerprint not in seen_request_fingerprints:
                all_requests.append(req)
                seen_request_fingerprints.add(fingerprint)

        return all_requests


class Html:
    def __init__(self, text: str, url: str, encoding: str = "utf-8", allow_fragments: bool = False):
        self._content = text
        self._url = url
        self._base = None
        # bs4 emits XMLParsedAsHTMLWarning when it parses an XML document (e.g. an RSS
        # feed) with the HTML parser. Scanning arbitrary responses this way is intended,
        # so we silence that warning to avoid polluting the crawl output.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", category=XMLParsedAsHTMLWarning)
            try:
                self._soup = BeautifulSoup(self._content, parser_name)
            except (ParserRejectedMarkup, ValueError):
                self._soup = BeautifulSoup("", parser_name)
        self._encoding = encoding
        self._allow_fragments = allow_fragments

        try:
            self._fld = get_fld(url)
        except TldDomainNotFound:
            self._fld = urlparse(url).netloc

        base_tag = self._soup.find("base", href=True)
        if base_tag:
            # The base is a URL like another one: relative to the page, and not always a directory.
            # Browsers ignore one that cannot be a base (malformed, javascript:, data:...).
            self._base = make_absolute(self._url, base_tag["href"], allow_fragments=False) or None

    @not_empty
    def _scripts(self) -> Iterator[str]:
        url_parts = urlparse(self._base or self._url)
        scheme = url_parts.scheme

        for tag in self.soup.find_all("script", src=True):
            try:
                parts = urlparse(tag["src"])
            except ValueError:
                # Malformed URL such as "http://[": a browser doesn't load this script
                continue

            if parts.scheme:
                if parts.netloc:
                    # Full absolute URL
                    script_url = urlunparse((parts.scheme, parts.netloc, parts.path, parts.params, parts.query, ''))
                else:
                    # Malformed absolute URL (no host)
                    continue
            elif parts.netloc:
                # Protocol relative URL
                script_url = urlunparse((scheme, parts.netloc, parts.path, parts.params, parts.query, ''))
            else:
                # Internal relative URL
                script_url = urlunparse(('', '', parts.path, parts.params, parts.query, ''))
            yield script_url

    @property
    def soup(self) -> BeautifulSoup:
        """Returns a parsable BeautifulSoup representation of the webpage.

        @rtype: BeautifulSoup
        """
        return self._soup

    async def clean(self):
        if self._soup is not None:
            self._soup.decompose()
            del self._soup

    def _make_absolute(self, url: str) -> str:
        return make_absolute(self._base or self._url, url, allow_fragments=self._allow_fragments)

    @property
    @lru_cache(maxsize=2)
    def scripts(self) -> List[str]:
        """List of URLs of imported JS scripts. Query strings and anchors are removed.

        @rtype: list
        """
        return [url for script_url in self._scripts() if (url := self._make_absolute(script_url))]

    def iter_frames(self) -> Iterator[str]:
        """Returns the absolute URLs of frames loaded in the webpage."""
        for tag in self.soup.find_all(["frame", "iframe"], src=True):
            value = self._cleanup_fragment(tag["src"]).strip()
            if value:
                fixed_url = self._make_absolute(value)
                if fixed_url:
                    yield fixed_url

    def _cleanup_fragment(self, url: str) -> str:
        if self._allow_fragments:
            return url
        return url.split("#")[0]

    @not_empty
    def _iter_raw_links(self) -> Iterator[str]:
        """Generator returning all raw URLs found in HTML "a href", frame's src tags and redirections."""
        for tag in self.soup.find_all("a", href=True):
            yield self._cleanup_fragment(tag["href"]).strip()

        for tag in self.soup.find_all(["frame", "iframe"], src=True):
            yield self._cleanup_fragment(tag["src"]).strip()

        for tag in self.soup.find_all("form", action=True):
            yield tag["action"]

        for tag in self.soup.find_all("button", formaction=True):
            yield tag["formaction"]

    @not_empty
    def _iter_links(self) -> Iterator[str]:
        """Generator returning all links in the webpage. Beware of duplicates.

        @rtype: generator
        """
        for link in self._iter_raw_links():
            yield self._make_absolute(link)

    @property
    def links(self) -> List[str]:
        """List of unique links in the webpage.

        @rtype: list
        """
        return list(set(self._iter_links()))

    def is_external_to_domain(self, url: str) -> bool:
        """Returns True if url is under another TLD than the crawled URL, False otherwise.

        @type url: str
        @param url: An absolute URL (with protocol prefix)
        @rtype: bool
        """
        try:
            fld = get_fld(url)
        except TldDomainNotFound:
            # Not yet known TLD or IP address or local hostname
            fld = urlparse(url).netloc
        except TldBadUrl:
            fld = None
        return fld != self._fld

    def is_internal_to_domain(self, url: str) -> bool:
        """Returns True if url is under the same TLD as the crawled URL, False otherwise.

        @type url: str
        @rtype: bool
        """
        return not self.is_external_to_domain(url)

    @property
    def title(self) -> str:
        """Returns the content of the title HTML tag"""
        # Pages without a head element (fragments, hand-written pages) still have a title
        title = self.soup.head.title if self.soup.head is not None else None
        if title is None:
            title = self.soup.title
        if title is not None:
            return title.text
        return ""

    @property
    def base_url(self) -> str:
        """Returns the base URL used for links in the webpage or None if not specified"""
        __ = self.soup
        return self._base

    @property
    def metas(self) -> Dict[str, str]:
        """Returns a dictionary of all metas tags with name attribute as the key and content attribute as the value."""
        metas = {}
        if self.soup.head is not None:
            for meta_tag in self.soup.head.find_all("meta", attrs={"name": True, "content": True}, content=True):
                tag_name = meta_tag["name"].lower().strip()
                if tag_name:
                    metas[tag_name] = meta_tag["content"]

        return metas

    @property
    def multi_meta(self) -> List[Tuple[str, str]]:
        """Returns a list of tuples of all metas tags with name attribute as the first element of the tuple and content
           attribute as last element of the tuple. Useful when multiple meta tags have the same name but different
           content.
        """
        metas = []
        if self.soup.head is not None:
            for meta_tag in self.soup.head.find_all("meta", attrs={"name": True, "content": True}):
                tag_name = meta_tag["name"].lower().strip()
                if tag_name:
                    metas.append((tag_name, meta_tag["content"]))

        return metas

    @property
    def description(self) -> str:
        """Returns the content of the meta description tag in the HTML header.

        @rtype: str
        """
        return self.metas.get("description", "")

    @property
    def keywords(self) -> List[str]:
        """Returns the content of the meta keywords tag in the HTML header.

        @rtype: list
        """
        return self.metas.get("keywords", "").split(",")

    @property
    def generator(self) -> str:
        """Returns the content of the meta generator tag in the HTML header.

        @rtype: str
        """
        return self.metas.get("generator", "")

    @property
    def text_only(self) -> str:
        """Returns the displayed text of a webpage (without HTML tags).

        The title is kept on purpose: the sql module compares these texts, and the title may be the only
        difference between two pages.
        """
        # if "text" in self.type and self.size:
        texts = self.soup.find_all(string=True)

        def is_visible(element):
            if len(element.strip()) == 0:
                return False
            if isinstance(element, (Comment, Doctype)):
                return False
            if element.parent.name in ["style", "script", "head"]:
                return False
            return True

        text = " ".join(filter(is_visible, texts)).replace("\r\n", " ").replace("\n", " ")
        return text

    @property
    def favicon_url(self) -> str:
        """Returns the URL of the favicon specified in the webpage.

        This method looks for a link tag with a rel value of "icon" or "shortcut icon".
        URL defaults to "/favicon.ico" if no such tag was found in the webpage.

        @rtype: str
        """

        icon_tag = self.soup.find("link", rel=re.compile(r".*\bicon\b.*", flags=re.I), href=True)
        if icon_tag:
            icon_uri = icon_tag["href"]
            if icon_uri.startswith("data:"):
                return ""

            return self._make_absolute(icon_uri)
        return self._make_absolute("/favicon.ico")

    @property
    def images_urls(self) -> List[str]:
        """Returns a list of full images URLs found in the webpage.

        @rtype: list
        """
        urls = set()
        for image_tag in self.soup.find_all("img", src=True):
            image_rel_url = image_tag["src"]
            if not image_rel_url or image_rel_url.startswith("#"):
                continue

            image_url = self._make_absolute(image_rel_url)
            if image_url:
                urls.add(image_url)
        return list(urls)

    @property
    @not_empty
    def extra_urls(self) -> Iterator[str]:
        # Extract URLs for special tags attributes that may reference any kind of resource.
        # See http://htmlreference.io/
        if self._base:
            yield self._base
        for tag in self.soup.find_all(["area", "link"], href=True):
            yield self._make_absolute(tag["href"])
        for tag in self.soup.find_all(["audio", "embed", "img", "script", "source", "track", "video"], src=True):
            yield self._make_absolute(tag["src"])
        for tag in self.soup.find_all(["blockquote", "del", "ins", "q"], cite=True):
            yield self._make_absolute(tag["cite"])
        for tag in self.soup.find_all("object", data=True):
            yield self._make_absolute(tag["data"])
        for tag in self.soup.find_all("param", attrs={"name": "movie", "value": True}):
            yield self._make_absolute(tag["value"])
        for tag in self.soup.find_all(["img", "source"], srcset=True):
            for url in split_srcset(tag["srcset"]):
                yield self._make_absolute(url)

    @property
    def js_redirections(self) -> List[str]:
        """Returns a list or redirection URLs found in the javascript code of the webpage.

        @rtype: list
        """
        # We search directly in the full webpage, so we will be able to find commented redirections or those in events
        urls = {self._make_absolute(redirection) for redirection in extract_js_redirections(self._content)}
        if "" in urls:
            urls.remove("")

        return list(urls)

    @property
    def html_redirections(self) -> List[str]:
        urls = set()
        for meta_tag in self.soup.find_all("meta", attrs={"content": True, "http-equiv": True}):
            if meta_tag and meta_tag["http-equiv"].lower() == "refresh":
                content = meta_tag["content"]
                # Browsers ignore a refresh without a time: the URL is still worth a visit
                start = META_REFRESH_TIME.match(content) or re.search(r"(?=url\s*=)", content, flags=re.I)
                if start:
                    match = META_REFRESH_URL.match(content, start.end())
                    url = next((part for part in match.group("dq", "sq", "bare") if part), "").strip()
                    if url:
                        urls.add(self._make_absolute(url))
        return [url for url in urls if url]

    @property
    def all_redirections(self) -> Set[str]:
        result = set()
        result.update(self.js_redirections)
        result.update(self.html_redirections)
        return result

    def _iter_forms_with_controls(self) -> Iterator[Tuple[Tag, List[Tag]]]:
        """Every form with its controls, as browsers associate them.

        They are the controls inside the form, then the ones elsewhere in the page whose form attribute is the id of
        the form. A control inside a form but naming another one only belongs to that other form.
        """
        tags_by_id: Dict[str, Tag] = {}
        for tag in self.soup.find_all(id=True):
            tags_by_id.setdefault(tag["id"], tag)
        # An empty id names nothing
        tags_by_id.pop("", None)

        # Tags are compared by content, which is slow and makes identical fields equal: hence the id()
        owner_ids: Dict[int, int] = {}
        controls_by_owner: Dict[int, List[Tag]] = {}
        for control in self.soup.find_all(FORM_CONTROLS, attrs={"form": True}):
            owner = tags_by_id.get(control["form"])
            if owner is not None and owner.name == "form":
                owner_ids[id(control)] = id(owner)
                controls_by_owner.setdefault(id(owner), []).append(control)

        for form in self.soup.find_all("form"):
            inside = form.find_all(FORM_CONTROLS)
            inside_ids = {id(control) for control in inside}
            controls = [control for control in inside if owner_ids.get(id(control), id(form)) == id(form)]
            controls += [
                control for control in controls_by_owner.get(id(form), []) if id(control) not in inside_ids
            ]
            yield form, controls

    # pylint: disable=too-many-branches
    def iter_forms(self) -> Iterator[HtmlForm]:
        """Returns a generator of HtmlForm objects extracted from the Response.

        @rtype: generator
        """
        for form, controls in self._iter_forms_with_controls():
            url = self._make_absolute(form.attrs.get("action", "").strip() or self._url)
            # If no method is specified then it's GET. If an invalid method is used then it fallbacks to GET too.
            method = "POST" if form.attrs.get("method", "GET").upper() == "POST" else "GET"
            enctype = form_enctype(form.attrs.get("enctype"), method)

            form_fields: List[HtmlFormField] = []
            form_actions: Set[str] = set()
            radio_inputs = {}

            # Check "input" tags first
            for input_field in with_attribute(controls, "input", "name"):
                input_name = input_field["name"]
                input_value = input_field.get("value")
                input_type = input_field.attrs.get("type", "text").lower()

                if input_type == "image":
                    for axis in ("x", "y"):
                        form_fields.append(
                            HtmlFormField(
                                name=f"{input_name}.{axis}",
                                tag_type="image",  # Custom type to distinguish from input types
                                value=None,
                                attributes={}
                            )
                        )
                    continue

                # Handle radio buttons: collect all values first
                if input_type == "radio":
                    if input_name not in radio_inputs:
                        radio_inputs[input_name] = []

                    radio_inputs[input_name].append({
                        "value": input_value,
                        "checked": "checked" in input_field.attrs
                    })
                else:
                    form_fields.append(
                        HtmlFormField(
                            name=input_name,
                            tag_type=input_type,
                            value=input_value,
                            attributes=input_field.attrs or {},
                        )
                    )

            # Now process radio buttons after all options for a name are collected
            for radio_name, options in radio_inputs.items():
                values = []
                for option in options:
                    if option["value"] is None:
                        # Missing a "value" attribute
                        continue

                    if option["checked"]:
                        values.insert(0, option["value"])
                    else:
                        values.append(option["value"])

                form_fields.append(
                    HtmlFormField(
                        name=radio_name,
                        tag_type="radio",
                        value=values or None,
                        attributes={},
                    )
                )

            # Collect formaction attributes
            for input_field in with_attribute(controls, "input", "formaction"):
                form_actions.add(self._make_absolute(input_field["formaction"].strip() or self._url))

            for button_field in (control for control in controls if control.name == "button"):
                if "name" in button_field.attrs:
                    form_fields.append(
                        HtmlFormField(
                            name=button_field["name"],
                            tag_type="button_submit",  # Custom type to distinguish from input types
                            value=button_field.get("value"),
                            attributes=button_field.attrs or {}
                        )
                    )
                if "formaction" in button_field.attrs:
                    form_actions.add(self._make_absolute(button_field["formaction"].strip() or self._url))

            if any(
                    image["type"] == "image" and "name" not in image.attrs
                    for image in with_attribute(controls, "input", "type")
            ):
                for axis in ("x", "y"):
                    form_fields.append(
                        HtmlFormField(
                            name=axis,
                            tag_type="image",  # Custom type to distinguish from input types
                            value=None,
                            attributes={}
                        )
                    )

            for select in with_attribute(controls, "select", "name"):
                form_fields.extend(select_fields(select))

            for text_area in with_attribute(controls, "textarea", "name"):
                form_fields.append(
                    HtmlFormField(
                        name=text_area["name"],
                        tag_type="textarea",
                        value=text_area.text or "",
                        attributes=text_area.attrs or {}
                    )
                )

            # Create the HtmlForm object
            html_form = HtmlForm(
                action=url,
                method=method,
                enctype=enctype,
                url=self._url,  # The URL of the page where the form was found
                fields=form_fields,
                form_actions=form_actions
            )
            yield html_form

    def find_login_form(self) -> Tuple[Optional[Request], int, int]:
        """Returns the login Request extracted from the Response, the username and password fields."""

        for form, controls in self._iter_forms_with_controls():
            username_field_idx = []
            password_field_idx = []

            checked_radios = {
                radio["name"] for radio in with_attribute(controls, "input", "name")
                if radio.get("type", "").lower() == "radio" and "checked" in radio.attrs
            }
            fields = [
                (field, value) for field in controls if field.name in ("input", "select") and "name" in field.attrs
                for value in login_form_values(field, checked_radios)
            ]
            for i, (input_field, _) in enumerate(fields):
                if input_field.name != "input":
                    continue

                input_type = input_field.attrs.get("type", "text").lower()
                input_name = input_field.attrs.get("name", "undefined").lower()
                input_id = input_field.attrs.get("id", "undefined").lower()
                if input_type == "email":
                    username_field_idx.append(i)

                elif input_type == "text" and (
                        any(field_name in input_name for field_name in ["mail", "user", "login", "name"]) or
                        any(field_id in input_id for field_id in ["mail", "user", "login", "name"])
                ):
                    username_field_idx.append(i)

                elif input_type == "password":
                    password_field_idx.append(i)

            # ensure login form
            if len(username_field_idx) == 1 and len(password_field_idx) == 1:
                url = self._make_absolute(form.attrs.get("action", "").strip() or self._url)
                if not url:
                    # The action cannot be requested (javascript:, mailto:, malformed port...)
                    continue

                method = form.attrs.get("method", "GET").strip().upper()
                enctype = form_enctype(form.attrs.get("enctype"), method)
                params = [[field["name"], value] for field, value in fields]
                # A browser also sends the submit button used, by default the first one of the form. An <input> is
                # already listed above, a <button> is not.
                submit = next(filter(is_submit_button, controls), None)
                if submit is not None and submit.name == "button" and submit.get("name"):
                    params.append([submit["name"], submit.get("value", "")])

                post_params = []
                get_params = []
                if method == "POST":
                    post_params = params
                else:
                    get_params = params

                login_form = Request(
                    url,
                    method=method,
                    post_params=post_params,
                    get_params=get_params,
                    encoding=self._encoding,
                    referer=self._url,
                    enctype=enctype,
                )

                return login_form, username_field_idx[0], password_field_idx[0]

        return None, 0, 0

    def extract_disconnect_urls(self) -> List[str]:
        """
        Extract all the disconnect urls on the given page and returns them.
        """
        disconnect_urls = []
        for link in self.links:
            if re.search(DISCONNECT_REGEX, link) is not None:
                disconnect_urls.append(link)
        return disconnect_urls

    def is_logged_in(self) -> bool:
        # If we find logging errors on the page
        if self._soup.find(string=re.compile(CONNECT_ERROR_REGEX)) is not None:
            return False
        # If we find a disconnect button on the page
        return self._soup.find(string=re.compile(DISCONNECT_REGEX)) is not None
