# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2020-2026 Nicolas Surribas
# Copyright (C) 2021-2024 Cyberwatch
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
import dataclasses
from configparser import ConfigParser
import re
from typing import Tuple, List, Dict, Any
from os.path import join as path_join

from bs4 import BeautifulSoup, element

from wapitiCore.attack.attack import PayloadType, random_string
from wapitiCore.net import Response
from wapitiCore.net.web import urlparse


# Everything under those tags will be treated as text
from wapitiCore.parsers.html_parser import Html


@dataclasses.dataclass
class PayloadInfo:
    payload: str
    type: PayloadType
    name: str
    injection_type: str


NONEXEC_PARENTS = {
    "iframe",
    "noframes",
    "noembed",
    "noscript",
    "plaintext",
    "style",
    "template",
    "textarea",
    "title",
    "xmp",
    "frameset"
}


def find_non_exec_parent(tag: element.PageElement) -> str:
    """Return the tag name of the most upper parent preventing JS execution"""
    no_exec_parent = ""
    for parent in tag.parents:
        if parent and parent.name in NONEXEC_PARENTS:
            no_exec_parent = parent.name

    return no_exec_parent


def is_context_executable(node: element.PageElement) -> bool:
    """Returns whether the current tag doesn't follow a tag that stop JS execution (such as frameset)."""
    # Search for any frameset sat that appeared before in the DOM but weren't parent
    if set(node.find_all_previous("frameset")) - set(node.find_parents("frameset")):
        return False
    return True


def get_special_attributes(node: element.PageElement) -> set[str]:
    """
    Extracts special attributes from a BeautifulSoup tag element.
    Special attributes are those that can influence the behavior of XSS payloads.
    """
    specials = set()
    # We don't care about the value of the following attributes, but we need to know if they are present
    for attribute in ("href", "src", "style"):
        if attribute in node.attrs:
            specials.add(attribute)

    if "type" in node.attrs:
        specials.add(f"type={node.attrs['type'].lower()}")
    # BeautifulSoup returns a list for the rel attribute of the tags it is defined for (a, link...),
    # an empty one for rel="". On other tags it is a string like any attribute.
    rel = node.attrs.get("rel")
    if isinstance(rel, str):
        rel = rel.split()
    if rel:
        specials.add(f"rel={rel[0].lower()}")
    return specials


def get_similar_case_replacement(original_keyword: str, new_keyword: str) -> str:
    """
    Replaces a keyword with another, preserving the case of each character from the original keyword.
    For example, "FoO" with "bAr" would become "BaR".
    """
    assert len(original_keyword) == len(new_keyword)
    result = ""
    for old_char, new_char in zip(original_keyword, new_keyword):
        if old_char.islower():
            result += new_char.lower()
        else:
            result += new_char.upper()
    return result


def replace_with_unique_values(text: str, keyword: str) -> Tuple[str, List[str]]:
    """
    Replaces all occurrences of a keyword in a string with unique, randomly generated strings of the same length.
    This is used to distinguish between multiple reflections of the same parameter in the page.
    """
    new_text = text
    lower_text = text.lower()
    start = 0
    taints = []
    taints_lower = set()
    while True:
        try:
            start = lower_text.index(keyword, start)
        except ValueError:
            break

        end = start + len(keyword)
        old_string = text[start:end]
        # A short random string may already be in the page (or be another taint): it would then be
        # reported in contexts where the keyword is not reflected. Draw again, with a bound in case the
        # keyword is too short to give enough different values.
        for __ in range(100):
            replacement = get_similar_case_replacement(old_string, random_string("x", len(old_string)))
            if replacement.lower() not in new_text.lower() and replacement.lower() not in taints_lower:
                break
        taints.append(replacement)
        taints_lower.add(replacement.lower())
        new_text = new_text.replace(old_string, replacement, 1)
        start = end

    return new_text, taints


def put_back_code_in_context(context: Dict[str, Any], tainted_code: str, original_code: str):
    """
    Replaces the tainted (unique) string with the original reflected code in the context dictionary's values.
    """
    for key, value in context.items():
        if isinstance(value, str):
            context[key] = value.replace(tainted_code, original_code)


def find_separator(html_code: str, tainted_attr_value: str, tag_name: str, attr_name: str = None) -> str:
    """
    Finds the separator (quote character) used for an attribute value in the HTML code.
    It can be a single quote, a double quote, or nothing.
    """
    lower_code = html_code.lower()
    code_index = lower_code.index(tainted_attr_value)
    tag_index = lower_code.rindex("<" + tag_name, 0, code_index)
    tag_end = lower_code.index(">", code_index + len(tainted_attr_value))
    attributes_string = lower_code[tag_index + len(tag_name):tag_end]

    if attr_name:
        pattern = re.compile(rf"{re.escape(attr_name.lower())}\s*=\s*(?:(['\"])(.*?)\1|([^\s>]*))", re.IGNORECASE)
        for match in pattern.finditer(attributes_string):
            quote = match.group(1)
            val = match.group(2) if quote else match.group(3)
            if val and tainted_attr_value in val:
                return quote if quote else ""

    pattern = re.compile(r"([^\s>=]+)\s*=\s*(?:(['\"])(.*?)\2|([^\s>]*))", re.IGNORECASE)
    for match in pattern.finditer(attributes_string):
        quote = match.group(2)
        val = match.group(3) if quote else match.group(4)
        if val and tainted_attr_value in val:
            return quote if quote else ""

    return ""


def get_context_list(html_code: str, original_keyword: str) -> List[Dict[str, str]]:
    """
    Analyzes an HTML string to find all the different contexts where a keyword is reflected.
    Contexts can be tag names, attribute names, attribute values, text, or comments.
    """
    tainted_code, taints = replace_with_unique_values(html_code, original_keyword)
    root_node = BeautifulSoup(tainted_code, "html.parser")
    context_list = []

    #  print("Keyword is: {0}".format(keyword))
    for keyword in taints:
        keyword = keyword.lower()
        # if keyword in found_taints:
        #     continue

        for node in root_node.descendants:

            # Several taints may be found in the same node but a taint will appear only once in the code
            if keyword in str(node).lower():
                if isinstance(node, element.Tag) and is_context_executable(node):
                    events = set(name for name in node.attrs.keys() if name.startswith("on"))
                    if keyword in str(node.attrs).lower():
                        for attr_name, attr_value in node.attrs.items():
                            # Be careful: attr_value may be a list, for example with attribute "rel" of tag "link"
                            if keyword in str(attr_value).lower():
                                # print("Found in attribute value {0} of tag {1}".format(attr_name, bs_node.name))
                                bad_parent = find_non_exec_parent(node)

                                try:
                                    separator = find_separator(tainted_code, keyword, node.name, attr_name)
                                except ValueError:
                                    separator = ""

                                context = {
                                    "type": "attrval",
                                    "name": attr_name,
                                    "tag": node.name,
                                    "non_exec_parent": bad_parent,
                                    "events": events,
                                    "separator": separator
                                }

                                special_attributes = get_special_attributes(node)
                                if special_attributes:
                                    context["special_attributes"] = special_attributes

                                put_back_code_in_context(context, keyword, original_keyword)
                                if context not in context_list:
                                    context_list.append(context)

                            if keyword in attr_name:
                                # print("Found in attribute name {0} of tag {1}".format(attr_name, bs_node.name))
                                bad_parent = find_non_exec_parent(node)
                                context = {
                                    "type": "attrname",
                                    "name": attr_name,
                                    "tag": node.name,
                                    "non_exec_parent": bad_parent,
                                    "events": events
                                }

                                special_attributes = get_special_attributes(node)
                                if special_attributes:
                                    context["special_attributes"] = special_attributes

                                put_back_code_in_context(context, keyword, original_keyword)
                                if context not in context_list:
                                    context_list.append(context)

                    elif keyword in node.name.lower():
                        # print("Found in tag name")
                        bad_parent = find_non_exec_parent(node)
                        context = {
                            "type": "tag",
                            "value": node.name,
                            "non_exec_parent": bad_parent,
                            "events": events
                        }

                        put_back_code_in_context(context, keyword, original_keyword)
                        if context not in context_list:
                            context_list.append(context)

                elif isinstance(node, element.Comment) and is_context_executable(node):
                    # print("Found in comment, tag {0}".format(parent.name))
                    bad_parent = find_non_exec_parent(node)
                    context = {"type": "comment", "parent": node.parent.name, "non_exec_parent": bad_parent}
                    put_back_code_in_context(context, keyword, original_keyword)
                    if context not in context_list:
                        context_list.append(context)

                elif isinstance(node, element.NavigableString) and is_context_executable(node):
                    # print("Found in text, tag {0}".format(parent.name))
                    bad_parent = find_non_exec_parent(node)
                    context = {"type": "text", "parent": node.parent.name, "non_exec_parent": bad_parent}
                    put_back_code_in_context(context, keyword, original_keyword)
                    if context not in context_list:
                        context_list.append(context)

    return context_list


def load_payloads_from_ini(filename: str, external_endpoint: str) -> List[Dict[str, str]]:
    """
    Loads and parses XSS payloads from a specified INI file.
    It replaces placeholders like [EXTERNAL_ENDPOINT] with actual values.
    """
    config_reader = ConfigParser(interpolation=None)
    payloads = []

    with open(filename, 'r', encoding='utf-8') as file_data:
        config_reader.read_file(file_data)
    external_endpoint = external_endpoint if external_endpoint.endswith('/') else external_endpoint + "/"
    parts = urlparse(external_endpoint)
    proto_endpoint = parts.netloc + parts.path

    for section in config_reader.sections():
        payload = config_reader[section]["payload"]
        value = config_reader[section]["value"]

        clean_payload = payload.strip(" \n")
        clean_payload = clean_payload.replace("[TAB]", "\t")
        clean_payload = clean_payload.replace("[LF]", "\n")
        clean_payload = clean_payload.replace("[FF]", "\x0c")
        clean_payload = clean_payload.replace("[EXTERNAL_ENDPOINT]", external_endpoint)
        clean_payload = clean_payload.replace("[PROTO_ENDPOINT]", proto_endpoint)

        clean_value = value.replace("[EXTERNAL_ENDPOINT]", external_endpoint)
        clean_value = clean_value.replace("[PROTO_ENDPOINT]", proto_endpoint)

        infos = {
            "name": section,
            "payload": clean_payload,
            "tag": config_reader[section]["tag"].split(","),
            "attribute": config_reader[section]["attribute"],
            "value": clean_value,
            "case_sensitive": config_reader.getboolean(section, "case_sensitive", fallback=True),
            "close_tag": config_reader.getboolean(section, "close_tag", fallback=True),
            "injection_type": config_reader[section]["injection_type"],
        }

        if "requirements" in config_reader[section]:
            infos["requirements"] = set(config_reader[section]["requirements"].split(","))

        payloads.append(infos)

    return payloads


def meet_requirements(payload_requirements: List[str], special_attributes: List[str]) -> str:
    """
    Checks if a payload's requirements are met by the current context.
    If not, it tries to generate a prefix for the payload to meet them.
    Raises RuntimeError if requirements conflict with the context.
    """
    # payload_requirements is a set of attr_name or attr_name=value strings
    payload_prefix = ""
    for requirement in payload_requirements:
        if "!" not in requirement and requirement not in special_attributes:  # Condition isn't met but we may fix it
            if "=" in requirement:
                # Hardest case: Make sure there isn't an attribute with the same name but different value (conflict)
                expected_attribute, expected_value = requirement.split("=")
                if any(attribute.startswith(expected_attribute + "=") for attribute in special_attributes):
                    raise RuntimeError("Requirement cannot be met")
            else:
                # We just name the attribute to appear whatever the value
                expected_attribute = requirement
                expected_value = "z"  # Can be anything

            payload_prefix += f"[ATTR_SEP]{expected_attribute}=[VALUE_SEP]{expected_value}"
        elif "!" in requirement:
            if requirement.replace("!", "") in special_attributes:
                raise RuntimeError("Requirement cannot be met")

    return payload_prefix


def apply_attrval_context(context: Dict[str, str], payloads: List[Dict[str, str]], code: str) -> List[PayloadInfo]:
    """
    Generates XSS payloads for a context where the injection is within an attribute's value.
    Example: <a href="our_string"></a>
    """
    result = []

    for payload_infos in payloads:
        if not payload_infos["close_tag"]:
            # Payload keeping the tag open
            if context["tag"] in payload_infos["tag"] and payload_infos["attribute"] not in context["events"]:
                if not context["separator"]:
                    attr_separator = " "
                    value_separator = ""
                else:
                    attr_separator = value_separator = context["separator"]

                if (
                        (set(payload_infos["tag"]) & {"frame", "iframe"} and payload_infos["attribute"] == "src") or
                        (payload_infos["tag"] == ["a"] and payload_infos["attribute"] == "href")
                ):
                    # This is a special case... Maybe we should improve that kind of behavior by having something
                    # similar to the match_type (from xssPayloads.ini) in the context
                    js_code = payload_infos["payload"].replace("__XSS__", code)
                else:
                    try:
                        js_code = "y"  # Not empty value to force non-fuzzy HTML interpretation
                        js_code += meet_requirements(
                            payload_infos.get("requirements", []),
                            context.get("special_attributes", [])
                        )
                        js_code += payload_infos["payload"].replace("__XSS__", code)
                        js_code = js_code.replace("[ATTR_SEP]", attr_separator)
                        js_code = js_code.replace("[VALUE_SEP]", value_separator)
                    except RuntimeError:
                        continue

                result.append(
                    PayloadInfo(
                        payload=js_code,
                        type=PayloadType.xss_non_closing_tag,
                        name=payload_infos["name"],
                        injection_type=payload_infos["injection_type"],
                    )
                )

        else:
            js_code = context["separator"]
            # we must deal differently with self-closing tags
            # see https://developer.mozilla.org/en-US/docs/Glossary/empty_element for reference
            if context["tag"].lower() in [
                    "area", "base", "br", "col", "embed", "hr", "img", "input", "keygen", "link", "meta", "param",
                    "source", "track", "wbr",
                    "frame"  # Not in Mozilla list, but I guess it is because it is deprecated
            ]:
                # We don't even need a slash to mark the end of the tag
                js_code += ">"
            else:
                js_code += "></" + context["tag"] + ">"

            if context["non_exec_parent"] == "frameset":
                if payload_infos["tag"] != ["frame"]:
                    continue
            elif context["non_exec_parent"]:
                js_code += "</" + context["non_exec_parent"] + ">"

            js_code += payload_infos["payload"].replace("__XSS__", code)
            result.append(
                PayloadInfo(
                    payload=js_code,
                    type=PayloadType.xss_closing_tag,
                    name=payload_infos["name"],
                    injection_type=payload_infos["injection_type"],
                )
            )

    return result


def apply_attrname_context(context: Dict[str, str], payloads: List[Dict[str, str]], code: str) -> List[PayloadInfo]:
    """
    Generates XSS payloads for a context where the injection is within an attribute's name.
    Example: <a our_string="/index.html">
    """
    result = []

    if code == context["name"]:
        for payload_infos in payloads:
            if not payload_infos["close_tag"]:
                # do new stuff
                pass
            else:
                js_code = '>'
                if context["non_exec_parent"]:
                    js_code += "</" + context["non_exec_parent"] + ">"
                js_code += payload_infos["payload"].replace("__XSS__", code)

                result.append(
                    PayloadInfo(
                        payload=js_code,
                        type=PayloadType.xss_closing_tag,
                        name=payload_infos["name"],
                        injection_type=payload_infos["injection_type"],
                    )
                )

    return result


def apply_tagname_context(context: Dict[str, str], payloads: List[Dict[str, str]], code: str) -> List[PayloadInfo]:
    """
    Generates XSS payloads for a context where the injection is within a tag's name.
    Example: <our_string name="column" />
    """
    result = []

    if context["value"].startswith(code):
        for payload_infos in payloads:
            if not payload_infos["close_tag"]:
                # do new stuff
                pass
            else:
                js_code = ""
                if context["non_exec_parent"]:
                    js_code += "</" + context["non_exec_parent"] + ">"
                js_code += payload_infos["payload"].replace("__XSS__", code)

                js_code = js_code[1:]  # use independent payloads, just remove the first character (<)
                result.append(
                    PayloadInfo(
                        payload=js_code,
                        type=PayloadType.xss_closing_tag,
                        name=payload_infos["name"],
                        injection_type=payload_infos["injection_type"],
                    )
                )
    else:
        for payload_infos in payloads:
            if not payload_infos["close_tag"]:
                # do new stuff
                pass
            else:
                js_code = "/>"
                if context["non_exec_parent"]:
                    js_code += "</" + context["non_exec_parent"] + ">"
                js_code += payload_infos["payload"].replace("__XSS__", code)
                result.append(
                    PayloadInfo(
                        payload=js_code,
                        type=PayloadType.xss_closing_tag,
                        name=payload_infos["name"],
                        injection_type=payload_infos["injection_type"],
                    )
                )

    return result


def apply_text_context(context: Dict[str, str], payloads: List[Dict[str, str]], code: str) -> List[PayloadInfo]:
    """
    Generates XSS payloads for a context where the injection is within a text node.
    Example: <textarea>our_string</textarea>
    """
    result = []
    prefix = ""

    if context["parent"] in ["script", "title", "textarea", "style"]:
        # we can't execute javascript under title or textarea tags and it's too hard to be sure our payload
        # will be executed if we have partial control over a script tag content, so let's escape them
        if context["non_exec_parent"] != "":
            prefix = "</" + context["non_exec_parent"] + ">"
        else:
            prefix = f"</{context['parent']}>"

    for payload_infos in payloads:
        if not payload_infos["close_tag"]:
            # do new stuff
            pass
        else:
            js_code = prefix + payload_infos["payload"].replace("__XSS__", code)
            result.append(
                PayloadInfo(
                    payload=js_code,
                    type=PayloadType.xss_closing_tag,
                    name=payload_infos["name"],
                    injection_type=payload_infos["injection_type"],
                )
            )

    return result


def apply_comment_context(context: Dict[str, str], payloads: List[Dict[str, str]], code: str) -> List[PayloadInfo]:
    """
    Generates XSS payloads for a context where the injection is within an HTML comment.
    Example: <!-- <div> whatever our_string blablah </div> -->
    """
    result = []

    prefix = "-->"
    if context["parent"] in ["script", "title", "textarea"]:
        # we can't execute javascript under title or textarea tags and it's too hard to be sure our payload
        # will be executed if we have partial control over a script tag content, so let's escape them
        if context["non_exec_parent"] != "":
            prefix += f"</{context['non_exec_parent']}>"
        else:
            prefix += f"</{context['parent']}>"

    for payload_infos in payloads:
        if not payload_infos["close_tag"]:
            # do new stuff
            pass
        else:
            js_code = prefix + payload_infos["payload"].replace("__XSS__", code)
            result.append(
                PayloadInfo(
                    payload=js_code,
                    type=PayloadType.xss_closing_tag,
                    name=payload_infos["name"],
                    injection_type=payload_infos["injection_type"],
                )
            )

    return result


def apply_context(context: Dict[str, str], payloads: List[Dict[str, str]], code: str) -> List[PayloadInfo]:
    """
    Dispatcher function that calls the appropriate 'apply_*_context' function based on the context type.
    """
    func = {
        "attrval": apply_attrval_context,
        "attrname": apply_attrname_context,
        "tag": apply_tagname_context,
        "text": apply_text_context,
        "comment": apply_comment_context
    }[context["type"]]

    return func(context, payloads, code)


def generate_payloads(
        html_code: str, code: str, payload_file: str, external_endpoint: str = "http://wapiti3.ovh/"
) -> List[PayloadInfo]:
    """
    Generate a list of potential XSS payloads based on where the provided code is reflected in the HTML.
    """
    # We must keep the original source code because bs gives us something that may differ...
    context_list = get_context_list(html_code, code)
    payload_list = load_payloads_from_ini(payload_file, external_endpoint)

    payloads = []

    for context in context_list:

        for context_payload in apply_context(context, payload_list, code):
            if context_payload not in payloads:
                payloads.append(context_payload)

    return payloads


def valid_xss_content_type(response: Response) -> bool:
    """Check whether the returned content-type header allows javascript evaluation."""
    # When no content-type is returned, browsers try to display the HTML
    if "content-type" not in response.headers:
        return True

    content_type = response.headers["content-type"]
    # text/html, application/xhtml+xml, text/xml and application/xml can all execute JavaScript
    for mime_type in ("text/html", "application/xhtml+xml", "text/xml", "application/xml"):
        if mime_type in content_type:
            return True
    return False


def compare(left_value: str, right_value: str, method: str, case_sensitive: bool = True) -> bool:
    """Compare two strings given a comparison method and case sensitivity"""
    if not case_sensitive:
        left_value = left_value.lower()
        right_value = right_value.lower()

    if method == "exact":
        return left_value == right_value
    if method == "starts_with":
        return left_value.startswith(right_value)

    raise ValueError(f"Unsupported comparison method {method}")


def check_payload(
        data_dir: str,
        payloads_file: str,
        external_endpoint: str,
        proto_endpoint: str,
        page: Html,
        payload: PayloadInfo,
        taint: str
) -> bool:
    """
    Checks if an XSS payload was successful by parsing the resulting HTML page
    and looking for the expected changes.
    """
    config_reader = ConfigParser(interpolation=None)
    with open(path_join(data_dir, payloads_file), encoding='utf-8') as payload_file:
        config_reader.read_file(payload_file)

    for section in config_reader.sections():
        if section == payload.name:
            expected_value = config_reader[section]["value"].replace('[EXTERNAL_ENDPOINT]', external_endpoint)
            expected_value = expected_value.replace("[PROTO_ENDPOINT]", proto_endpoint)
            expected_value = expected_value.replace("__XSS__", taint)
            tag_names = config_reader[section]["tag"].split(",")
            attribute = config_reader[section]["attribute"]
            case_sensitive = config_reader[section].getboolean("case_sensitive")
            match_type = config_reader[section].get("match_type", "exact")

            attribute_constraint = {attribute: True} if attribute not in ["full_string", "string"] else {}

            for tag in page.soup.find_all(tag_names, attrs=attribute_constraint):
                non_exec_parent = find_non_exec_parent(tag)

                if non_exec_parent and not (tag.name == "frame" and non_exec_parent == "frameset"):
                    continue

                if attribute == "string" and tag.string:
                    if case_sensitive:
                        if expected_value in tag.string:
                            return True
                    else:
                        if expected_value.lower() in tag.string.lower():
                            return True
                elif attribute == "full_string" and tag.string:
                    if compare(tag.string.strip(), expected_value, match_type, case_sensitive):
                        return True
                else:
                    # Found attribute specified in .ini file in attributes of the HTML tag
                    if attribute in tag.attrs:
                        if compare(tag[attribute], expected_value, match_type, case_sensitive):
                            return True

            break

    return False


if __name__ == "__main__":
    from pprint import pprint

    SOURCE_CODE = """<html>
    <head><title>Hello injection</title>
    <body>
    <a href="injection">General Kenobi</a>
    <!-- injection -->
    <input type=checkbox injection />
    <noscript><b>injection</b></noscript>
    </body>
    </html>
    """

    pprint(get_context_list(SOURCE_CODE, "injection"))
