import json
import time
from typing import Dict
from unittest import mock
from unittest.mock import MagicMock, mock_open

import respx2
import httpx2
import pytest

from wapitiCore.wappalyzer.wappalyzer import ApplicationData, ApplicationDataException, Wappalyzer
from wapitiCore.net.response import Response


@respx2.mock
@pytest.mark.asyncio
async def test_applicationdata():
    categories_file_path = "categories.txt"
    groups_file_path = "groups.txt"
    technologies_file_path = "technologies.txt"

    groups_text = """{
        "3": {
            "name": "Content"
        },
        "9": {
            "name": "Web development"
        },
        "7": {
            "name": "Servers"
        }
    }"""

    categories_text = """{
        "1": {
            "groups": [
                3
            ],
            "name": "CMS",
            "priority": 1
        },    
        "12": {
            "groups": [
                9
            ],
            "name": "JavaScript frameworks",
            "priority": 8
        },
        "27": {
            "groups": [
                9
            ],
            "name": "Programming languages",
            "priority": 5
        },
        "25": {
            "groups": [
                9
            ],
            "name": "JavaScript graphics",
            "priority": 6
        },
        "31": {
            "groups": [
            7
        ],
        "name": "CDN",
        "priority": 9
        }
    }"""

    technologies_text = """{
        "PHP": {
            "cats": [
                27
            ],
            "cookies": {
                "PHPSESSID": ""
            },
            "cpe": "cpe:/a:php:php",
            "description": "PHP is a general-purpose scripting language used for web development.",
            \"headers\": {\"Server\": \"php/?([\\\\d.]+)?\\\\;version:\\\\1\",\"X-Powered-By\": \"^php/?([\\\\d.]+)?\\\\;version:\\\\1\"},
            "icon": "PHP.svg",
            "url": \"\\\\.php(?:$|\\\\?)\",
            "website": "http://php.net"
        },
        "Akamai": {
            "cats": [
                31
            ],
            "description": "Akamai is global content delivery network (CDN) services provider for media and software delivery, and cloud security solutions.",
            "headers": {
                "X-Akamai-Transformed": "",
                "X-EdgeConnect-MidMile-RTT": "",
                "X-EdgeConnect-Origin-MEX-Latency": ""
            },
            "icon": "Akamai.svg",
            "pricing": [
                "poa"
            ],
            "saas": true,
            "website": "http://akamai.com"
        },
        "A-Frame": {
            "cats": [
                25
            ],
            "html": "<a-scene[^<>]*>",
            "icon": "A-Frame.svg",
            "implies": "three.js",
            "js": {
                \"AFRAME.version\": \"^(.+)$\\\\;version:\\\\1\"
            },
            \"scripts\": \"/?([\\\\d.]+)?/aframe(?:\\\\.min)?\\\\.js\\\\;version:\\\\1\",
            "website": "https://aframe.io"
        },
        "Angular": {
            "cats": [
                12
            ],
            "cpe": "cpe:2.3:a:angularjs:angular:*:*:*:*:*:*:*:*:*",
            "description": "Angular is a TypeScript-based open-source web application framework led by the Angular Team at Google.",
            "dom": {
                "[ng-version]": {
                    "attributes": {
                        "ng-version": "^([\\\\d\\\\.]+)\\\\;version:\\\\1"
                    }
                }
            },
            "excludes": [
                "AngularDart",
                "AngularJS"
            ],
            "icon": "Angular.svg",
            "implies": "TypeScript",
            "js": {
                "ng.coreTokens": "",
                "ng.probe": ""
            },
            "oss": true,
            "website": "https://angular.io"
        },
        "TypeScript": {
            "cats": [
                27
            ],
            "description": "TypeScript is an open-source language which builds on JavaScript by adding static type definitions.",
            "icon": "TypeScript.svg",
            "oss": true,
            "website": "https://www.typescriptlang.org"
        },
        "Umbraco": {
            "cats": [
                1
            ],
            "cookies": {
                "merchello": "\\\\;version:7"
            },
            "description": "Umbraco is an open-source Microsoft ASP.NET based content management system."
        }
    }"""

    def get_mock_open(files: Dict[str, str]):
        def open_mock(filename, *args, **kwargs):
            for expected_filename, content in files.items():
                if filename == expected_filename:
                    return mock_open(read_data=content).return_value
            raise FileNotFoundError('(mock) Unable to open {filename}')

        return MagicMock(side_effect=open_mock)

    files = {
        f'{categories_file_path}': categories_text,
        f'{groups_file_path}': groups_text,
        f'{technologies_file_path}': technologies_text,
    }

    with mock.patch("builtins.open", get_mock_open(files)):
        application_data = ApplicationData(categories_file_path, groups_file_path, technologies_file_path)

    assert application_data is not None
    assert len(application_data.get_applications()) == 6
    assert len(application_data.get_categories()) == 5
    assert len(application_data.get_groups()) == 3

    target_url = "http://perdu.com/"

    respx2.get(target_url).mock(
        return_value=httpx2.Response(
            200,
            text="<html><head><title>Vous Etes Perdu ?</title></head><body><adev-root ng-version=\"20.3.4\" _nghost-ng-c1178817259=\"\" ng-server-context=\"ssg\"><h1>Perdu sur l'Internet ?</h1> \
            <h2>Pas de panique, on va vous aider</h2> \
            <strong><pre>    * <----- vous &ecirc;tes ici</pre></strong></adev-root></body></html>",
            headers=[
                ('server', 'nginx/1.19.0'),
                ('content-type', 'text/html; charset=UTF-8'),
                ('x-powered-by', 'PHP/5.6.40-38+ubuntu20.04.1+deb.sury.org+1'),
                ('x-akamai-transformed', 'another text value')
            ]
        )
    )
    client = httpx2.Client(cookies= {"merchello":"RANDOM"})
    resp = client.get(target_url, follow_redirects=False)
    page = Response(resp)

    wappalyzer = Wappalyzer(application_data, page, {})
    result = wappalyzer.detect()

    # Value based detection result
    assert len(result) == 5
    assert result.get("PHP") is not None
    assert len(result.get("PHP").get("categories")) == 1
    assert result.get("PHP").get("categories")[0] == "Programming languages"
    assert len(result.get("PHP").get("groups")) == 1
    assert result.get("PHP").get("groups")[0] == "Web development"
    assert result.get("PHP").get("versions")[0] == "5.6.40"

    # Key based detection result
    assert result.get("Akamai") is not None
    assert len(result.get("Akamai").get("categories")) == 1
    assert result.get("Akamai").get("categories")[0] == "CDN"
    assert len(result.get("Akamai").get("groups")) == 1
    assert result.get("Akamai").get("groups")[0] == "Servers"

    # Dom attributes detection result
    assert result.get("Angular") is not None
    assert len(result.get("Angular").get("categories")) == 1
    assert result.get("Angular").get("categories")[0] == "JavaScript frameworks"
    assert len(result.get("Angular").get("groups")) == 1
    assert result.get("Angular").get("groups")[0] == "Web development"
    assert result.get("Angular").get("versions")[0] == "20.3.4"

    # Implies detection result
    assert result.get("TypeScript") is not None
    assert len(result.get("TypeScript").get("categories")) == 1
    assert result.get("TypeScript").get("categories")[0] == "Programming languages"
    assert len(result.get("TypeScript").get("groups")) == 1
    assert result.get("TypeScript").get("groups")[0] == "Web development"

    # Client cookies detection result
    assert result.get("Umbraco") is not None
    assert len(result.get("Umbraco").get("categories")) == 1
    assert result.get("Umbraco").get("categories")[0] == "CMS"
    assert len(result.get("Umbraco").get("groups")) == 1
    assert result.get("Umbraco").get("groups")[0] == "Content"
    assert result.get("Umbraco").get("versions")[0] == "7"

    assert result.get("A-Frame") is None


def _make_mock_open(files: Dict[str, str]):
    def open_mock(filename, *args, **kwargs):
        for expected_filename, content in files.items():
            if filename == expected_filename:
                return mock_open(read_data=content).return_value
        raise FileNotFoundError(f'(mock) Unable to open {filename}')
    return MagicMock(side_effect=open_mock)


def test_applicationdata_null_technologies_raises():
    files = {
        "categories.txt": '{"1": {"groups": [3], "name": "CMS", "priority": 1}}',
        "groups.txt": '{"3": {"name": "Content"}}',
        "technologies.txt": "null",
    }
    with mock.patch("builtins.open", _make_mock_open(files)):
        with pytest.raises(ApplicationDataException):
            ApplicationData("categories.txt", "groups.txt", "technologies.txt")


def test_applicationdata_invalid_json_technologies_raises():
    files = {
        "categories.txt": '{"1": {"groups": [3], "name": "CMS", "priority": 1}}',
        "groups.txt": '{"3": {"name": "Content"}}',
        "technologies.txt": "{not valid json",
    }
    with mock.patch("builtins.open", _make_mock_open(files)):
        with pytest.raises(ApplicationDataException):
            ApplicationData("categories.txt", "groups.txt", "technologies.txt")


def test_applicationdata_null_categories_raises():
    files = {
        "categories.txt": "null",
        "groups.txt": '{"3": {"name": "Content"}}',
        "technologies.txt": '{}',
    }
    with mock.patch("builtins.open", _make_mock_open(files)):
        with pytest.raises(ApplicationDataException):
            ApplicationData("categories.txt", "groups.txt", "technologies.txt")


def test_cookies_sharing_a_name():
    application_data = MagicMock()
    response = Response(
        httpx2.Response(
            200,
            headers=[
                ("set-cookie", "market_id=1; Path=/"),
                ("set-cookie", "market_id=2; Path=/shop"),
                ("set-cookie", "lang=fr"),
            ],
            text="<html></html>",
            request=httpx2.Request("GET", "http://perdu.com/shop/item"),
        ),
    )

    wappalyzer = Wappalyzer(application_data, response, {})
    assert sorted(wappalyzer._cookies["market_id"]) == ["1", "2"]  # pylint: disable=protected-access
    assert wappalyzer._cookies["lang"] == ["fr"]  # pylint: disable=protected-access


SLOW_PATTERN = r'<link[^>]* href=[^>]*?bootstrap(?:[^>]*?([\d]+\.[\d]+(?:\.[\d]+)?)|)[^>-]*?(?:\.min)?\.css\;version:\1'


def _write_database(folder, technologies: dict) -> ApplicationData:
    contents = {
        "categories": {"1": {"name": "CMS", "groups": [1]}}, "groups": {"1": {"name": "Content"}},
        "technologies": technologies
    }
    for name, content in contents.items():
        (folder / f"{name}.json").write_text(json.dumps(content), encoding="utf-8")
    return ApplicationData(*(str(folder / f"{name}.json") for name in contents))


def _response(content: str) -> Response:
    request = httpx2.Request("GET", "http://perdu.com/")
    return Response(httpx2.Response(200, text=content, request=request), "http://perdu.com/")


LIMITS = "wapitiCore.wappalyzer.wappalyzer"
# In a comment: the HTML parser of old Python versions is slow too on unclosed tags
HOSTILE = "<!-- " + "<link href=" * 5000 + " -->"


def test_slow_patterns_do_not_block_the_detection(tmp_path):
    data = _write_database(tmp_path, {
        "Bootstrap": {"cats": [1], "html": SLOW_PATTERN},
        "Slow DOM": {"cats": [1], "dom": {"p": {"text": SLOW_PATTERN}, "a": {"attributes": {"title": SLOW_PATTERN}}}},
        "Zope": {"cats": [1], "html": "zope-marker ([\\d.]+)\\;version:\\1"},
    })
    text = "&lt;link href=" * 5000
    page = f"zope-marker 1.2 <a title='{text}'></a><p>{text}</p>{HOSTILE}"

    with mock.patch(f"{LIMITS}.SEARCH_TIMEOUT", 0.2), mock.patch(f"{LIMITS}.logging.warning") as warning:
        detected = Wappalyzer(data, _response(page), {}).detect()

    # What comes after the slow patterns is still detected
    assert {name: values["versions"] for name, values in detected.items()} == {"Zope": ["1.2"]}
    assert warning.call_args[0][-1] == 3


def test_slow_patterns_do_not_hide_the_other_elements(tmp_path):
    """The time spent on the body is over: what the scripts and the headers tell is kept, and so are CSS selectors"""
    data = _write_database(tmp_path, {
        **{f"Slow {i}": {"cats": [1], "html": SLOW_PATTERN.replace("css", f"css{i}")} for i in range(10)},
        "By header": {"cats": [1], "headers": {"Server": "zope"}},
        "By script": {"cats": [1], "scriptSrc": "zope\\.js"},
        "By selector": {"cats": [1], "dom": "p"},
        "By html": {"cats": [1], "html": "zope-marker"},
    })
    response = _response(f"<html><body><p>zope-marker</p><script src='/zope.js'></script>{HOSTILE}</body></html>")
    response.headers["Server"] = "zope"
    with mock.patch(f"{LIMITS}.HTML_TIMEOUT", 0.5), mock.patch(f"{LIMITS}.logging.warning") as warning:
        # Results of the headless browser are kept too
        detected = Wappalyzer(data, response, {"Slow 1": ["4"]}).detect()

    assert set(detected) == {"By header", "By script", "By selector", "Slow 1"}
    assert "took too long" in warning.call_args_list[0][0][0]


@pytest.mark.parametrize("rule", [{"text": ""}, {"text": "never"}, {"attributes": {"text": "never"}}])
def test_nested_tags_do_not_block_the_detection(tmp_path, rule):
    """Reading the text of every nested tag is quadratic"""
    data = _write_database(tmp_path, {"Nested": {"cats": [1], "dom": {"div": rule}}})
    wappalyzer = Wappalyzer(data, _response("<html><body>" + "<div>" * 500 + "</body></html>"), {})
    with mock.patch(f"{LIMITS}.SELECTORS_TIMEOUT", 0.5), \
            mock.patch("bs4.element.Tag.getText", side_effect=lambda: time.sleep(0.2) or "") as get_text:
        assert not wappalyzer.detect()
    assert 0 < get_text.call_count < 10


def test_scripts_do_not_hide_the_html_code(tmp_path):
    data = _write_database(tmp_path, {
        "By header": {"cats": [1], "headers": {"Server": "zope"}},
        "By script": {"cats": [1], "scriptSrc": "zope\\.js"},
        "By html": {"cats": [1], "html": "zope-marker"},
    })
    response = _response("<html><body><p>zope-marker</p><script src='/zope.js'></script></body></html>")
    response.headers["Server"] = "zope"
    # There is no time left for the headers and the scripts
    with mock.patch(f"{LIMITS}.ELEMENTS_TIMEOUT", 0):
        assert set(Wappalyzer(data, response, {}).detect()) == {"By html"}


@pytest.mark.parametrize("selector, page", [
    ("#missing p", "<p>" * 3000),
    ("a[id='missing'] ~ p", "<p></p>" * 3000),
    ("p:nth-child(2n+1)", "<p></p>" * 3000),
    ("p:has(a)", "<p>" * 3000),
])
def test_slow_selectors_do_not_block_the_detection(tmp_path, selector, page):
    """Each tag is compared to all its ancestors, siblings or descendants"""
    data = _write_database(tmp_path, {"Slow": {"cats": [1], "dom": selector}})
    wappalyzer = Wappalyzer(data, _response(f"<html><body>{page}</body></html>"), {})
    with mock.patch(f"{LIMITS}.SELECTORS_TIMEOUT", 0.5), \
            mock.patch("soupsieve.SoupSieve.match", side_effect=lambda tag: time.sleep(0.2)) as match, \
            mock.patch(f"{LIMITS}.logging.warning") as warning:
        assert not wappalyzer.detect()
    assert 0 < match.call_count < 10
    assert "took too long" in warning.call_args[0][0]


@pytest.mark.parametrize("selector, expected", [
    ("#top p", ["1", "2"]),
    ("#top > p", ["1"]),
    ("#top>p , b", ["1", "4"]),
    ("i ~ p", ["3"]),
    ("i~p, #top\tdiv p", ["2", "3"]),
    ("p[title='a ~ b']", ["2"]),
    ("p[title~=b]", ["2"]),
    ("p:not(#top p)", ["3"]),
    ("p:not([title])", ["1", "3"]),
    ("div:has(> p[title]) > p", ["2"]),
    ("p:nth-last-of-type(1)", ["1", "2", "3"]),
])
def test_selectors(tmp_path, selector, expected):
    data = _write_database(tmp_path, {
        "Tag": {"cats": [1], "dom": {selector: {"text": "tag-(\\d)\\;version:\\1"}}}
    })
    page = "<div id=top><p>tag-1</p><div><p title='a ~ b'>tag-2</p></div></div><i></i><p>tag-3</p><b>tag-4</b>"
    detected = Wappalyzer(data, _response(f"<html><body>{page}</body></html>"), {}).detect()
    assert sorted(detected["Tag"]["versions"]) == expected


@pytest.mark.parametrize("selector, tag, other_case", [
    # Rules of the database, with tags taken from borlabs.io, emberjs.com and mui.com
    (
        "#BorlabsCookieBox",
        "<div data-nosnippet data-borlabs-cookie-consent-required='true' id='BorlabsCookieBox'>",
        "<div id='borlabscookiebox'>",
    ),
    (
        "meta[name$='/config/environment'][content^='%7B'], body.ember-application",
        '<meta name="ember-website/config/environment" content="%7B%22modulePrefix%22%3A%22ember-website%22">',
        '<meta name="ember-website/config/environment" content="%7b%22modulePrefix%22">',
    ),
    (
        "div.MuiBox-root, .MuiTypography-root",
        '<div class="MuiBox-root css-kza8y7">',
        '<div class="muibox-root css-kza8y7">',
    ),
])
@pytest.mark.parametrize("as_rule", [str, lambda selector: [selector], lambda selector: {selector: {"exists": ""}}])
def test_selectors_are_case_sensitive(tmp_path, selector, tag, other_case, as_rule):
    """As in a browser, the case matters in classes, ids and attribute values"""
    data = _write_database(tmp_path, {"Tag": {"cats": [1], "dom": as_rule(selector)}})
    assert set(Wappalyzer(data, _response(f"<!DOCTYPE html><html><body>{tag}"), {}).detect()) == {"Tag"}
    assert not Wappalyzer(data, _response(f"<!DOCTYPE html><html><body>{other_case}"), {}).detect()


def test_invalid_regex_is_ignored(tmp_path):
    data = _write_database(tmp_path, {
        "Broken": {"cats": [1], "html": "marker(", "dom": {"p": {"text": "[z-a]"}}},
        "Valid": {"cats": [1], "html": "marker"},
    })
    assert list(Wappalyzer(data, _response("<p>marker(</p>"), {}).detect()) == ["Valid"]


def test_slow_pattern_still_works_on_a_normal_page(tmp_path):
    data = _write_database(tmp_path, {"Bootstrap": {"cats": [1], "html": SLOW_PATTERN}})
    page = _response('<html><link rel="stylesheet" href="/css/bootstrap-5.3.2.min.css"></html>')
    assert Wappalyzer(data, page, {}).detect()["Bootstrap"]["versions"] == ["5.3.2"]
