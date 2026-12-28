import warnings
from unittest.mock import patch

import pytest
import respx
import httpx
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning

from wapitiCore.net.crawler import Response
from wapitiCore.parsers.html_parser import Html
import wapitiCore.parsers.html_parser as html_parser_module


def test_parsing_xml_does_not_emit_xml_as_html_warning():
    """Parsing an XML document (e.g. an RSS feed) with the HTML parser must not
    surface bs4's XMLParsedAsHTMLWarning, which would otherwise pollute the crawl output."""
    xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<rss version="2.0"><channel><title>Feed</title>'
        b'<item><link>http://example.com/article</link></item></channel></rss>'
    )
    with warnings.catch_warnings(record=True) as caught:
        # Keep the module-level filter registered at import time (do not reset it)
        page = Html(xml, "http://example.com/feed")
        _ = page.soup, list(page.links)

    assert not any(issubclass(w.category, XMLParsedAsHTMLWarning) for w in caught)


@respx.mock
def test_absolute_root():
    with open("tests/data/absolute_root_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(return_value=httpx.Response(200, text=data_body.read()))

        resp = httpx.get(url)
        page = Html(Response(resp).content, url)

        assert page.links == [url]


@respx.mock
def test_relative_root():
    with open("tests/data/relative_root_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(return_value=httpx.Response(200, text=data_body.read()))

        resp = httpx.get(url)
        page = Html(Response(resp).content, url)

        # We will get invalid hostnames with dots. Browsers do that too.
        assert set(page.links) == {url, "http://./", "http://../"}


@respx.mock
def test_relative_links():
    with open("tests/data/relative_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(return_value=httpx.Response(200, text=data_body.read()))

        resp = httpx.get(url)
        page = Html(Response(resp).content, url)

        assert set(page.links) == {
            url,
            "http://perdu.com/file.html",
            "http://perdu.com/resource",
            "http://perdu.com/folder/",
            "http://perdu.com/folder/file.html",
            "http://perdu.com/folder/file2.html",
            "http://perdu.com/file3.html",
            "http://perdu.com/?k=v",
            "http://perdu.com/file3.html?k=v",
            "http://perdu.com/folder/?k=v",
            "http://perdu.com/folder?k=v",
            "http://external.tld/",
            "http://external.tld/yolo?k=v",
        }


@respx.mock
def test_other_links():
    with open("tests/data/other_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(
            return_value=httpx.Response(301, text=data_body.read(), headers={"Location": "https://perdu.com/login"})
        )

        resp = httpx.get(url, follow_redirects=False)
        response = Response(resp)
        page = Html(response.content, url)

        assert sorted(page.iter_frames()) == [
            "http://perdu.com/frame1.html",
            "http://perdu.com/frame2.html",
            "http://perdu.com/iframe.html"
        ]
        assert page.scripts == ["http://perdu.com/script.js"]
        assert response.redirection_url == "https://perdu.com/login"
        assert set(page.images_urls) == {
            "http://perdu.com/img/logo.png",
            "http://perdu.com/img/header.png",
            "http://perdu.com/img/ads.php?id=5878545"
        }
        assert page.js_redirections == ["http://perdu.com/maintenance.html"]
        assert page.favicon_url == "http://perdu.com/favicon.ico"
        assert page.html_redirections == ["http://perdu.com/adblock.html"]


@respx.mock
def test_extra_links():
    with open("tests/data/extra_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(return_value=httpx.Response(200, text=data_body.read()))

        resp = httpx.get(url, follow_redirects=False)
        page = Html(Response(resp).content, url)

        assert set(page.extra_urls) == {
            "http://perdu.com/planets.gif",
            "http://perdu.com/sun.html",
            "http://perdu.com/mercur.html",
            "http://perdu.com/venus.html",
            "http://perdu.com/link.html",
            "http://perdu.com/audio.html",
            "http://perdu.com/embed.html",
            "http://perdu.com/horse.ogg",
            "http://perdu.com/horse.mp3",
            "http://perdu.com/video.html",
            "http://perdu.com/subtitles_en.vtt",
            "http://perdu.com/dopequote.html",
            "http://perdu.com/del.html",
            "http://perdu.com/ins.html",
            "http://perdu.com/q.html",
            "http://perdu.com/data.html",
            "http://perdu.com/high-def.jpg",
            "http://perdu.com/low-def.jpg",
            "http://perdu.com/img_orange_flowers.jpg",
            "http://perdu.com/style.css?should_not_be_crawled",
            "http://perdu.com/yolo.js?v=53"
        }


@respx.mock
def test_meta():
    with open("tests/data/meta.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(return_value=httpx.Response(200, text=data_body.read()))

        resp = httpx.get(url, follow_redirects=False)
        response = Response(resp)
        assert response.md5 == "2778718d04cfa16ffd264bd76b0cf18b"

        page = Html(response.content, url)
        assert page.title == "  -  Title :) "
        assert page.description == "Meta page"
        assert page.keywords == ["this", "is", " dope"]
        assert page.generator == "YoloCMS 1.0"
        assert page.text_only == "  -  Title :)  This is dope"
        assert page.favicon_url == "http://perdu.com/custom.ico"


@respx.mock
def test_base_relative_links():
    with open("tests/data/base_relative_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(return_value=httpx.Response(200, text=data_body.read()))

        resp = httpx.get(url)
        page = Html(Response(resp).content, url)

        assert set(page.links) == {
            url,
            "http://perdu.com/blog/file.html",
            "http://perdu.com/blog/resource",
            "http://perdu.com/blog/folder/",
            "http://perdu.com/blog/folder/file.html",
            "http://perdu.com/blog/folder/file2.html",
            "http://perdu.com/folder/file2.html",
            "http://perdu.com/",
            "http://perdu.com/blog/",
            "http://perdu.com/blog/file3.html",
            "http://perdu.com/blog/?k=v",
            "http://perdu.com/blog/?k=v2",
            "http://perdu.com/blog/file3.html?k=v",
            "http://perdu.com/blog/folder/?k=v",
            "http://perdu.com/blog/folder?k=v",
            "http://external.tld/",
            "http://external.tld/yolo?k=v",
        }


@respx.mock
def test_base_extra_links():
    with open("tests/data/base_extra_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(return_value=httpx.Response(200, text=data_body.read()))

        resp = httpx.get(url, follow_redirects=False)
        page = Html(Response(resp).content, url)

        assert set(page.extra_urls) == {
            "http://perdu.com/blog/",  # extracted from base href
            "http://perdu.com/blog/planets.gif",
            "http://perdu.com/blog/sun.html",
            "http://perdu.com/blog/mercur.html",
            "http://perdu.com/blog/venus.html",
            "http://perdu.com/blog/link.html",
            "http://perdu.com/blog/audio.html",
            "http://perdu.com/blog/embed.html",
            "http://perdu.com/blog/horse.ogg",
            "http://perdu.com/blog/horse.mp3",
            "http://perdu.com/blog/video.html",
            "http://perdu.com/blog/subtitles_en.vtt",
            "http://perdu.com/blog/dopequote.html",
            "http://perdu.com/blog/del.html",
            "http://perdu.com/blog/ins.html",
            "http://perdu.com/blog/q.html",
            "http://perdu.com/blog/data.html",
            "http://perdu.com/blog/high-def.jpg",
            "http://perdu.com/blog/low-def.jpg",
            "http://perdu.com/blog/img_orange_flowers.jpg"
        }


@respx.mock
def test_base_other_links():
    with open("tests/data/base_other_links.html", encoding="utf-8") as data_body:
        url = "http://perdu.com/"
        respx.get(url).mock(
            return_value=httpx.Response(301, text=data_body.read(), headers={"Location": "https://perdu.com/login"})
        )

        resp = httpx.get(url, follow_redirects=False)
        response = Response(resp)
        assert response.redirection_url == "https://perdu.com/login"

        page = Html(response.content, url)
        assert sorted(page.iter_frames()) == [
            "http://perdu.com/blog/frame1.html",
            "http://perdu.com/blog/frame2.html",
            "http://perdu.com/blog/iframe.html"
        ]

        assert page.scripts == ["http://perdu.com/blog/script.js"]

        assert set(page.images_urls) == {
            "http://perdu.com/blog/img/logo.png"
        }

        assert page.html_redirections == ["http://perdu.com/blog/adblock.html"]


def test_logged_in_success():
    with open("tests/data/logged_in.html", encoding="utf-8") as data_body:
        page = Html(data_body.read(), "http://perdu.com/index.php")
        assert page.is_logged_in()


def test_logged_in_failed_implicit():
    with open("tests/data/logged_in_failed_implicit.html", encoding="utf-8") as data_body:
        page = Html(data_body.read(), "http://perdu.com/index.php")
        assert not page.is_logged_in()


def test_logged_in_failed_explicit():
    with open("tests/data/logged_in_failed_explicit.html", encoding="utf-8") as data_body:
        page = Html(data_body.read(), "http://perdu.com/index.php")
        assert not page.is_logged_in()


def test_binary_content_does_not_raise():
    # BeautifulSoup raises ParserRejectedMarkup or ValueError on binary content (fonts, images…).
    # Html should silently fall back to an empty soup instead of crashing.
    binary_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x01"
    page = Html(binary_content, "https://perdu.com/logo.png")
    assert not page.links
    assert page.title == ""

    # Python 3.13 html.parser raises ValueError (not ParserRejectedMarkup) on some binary inputs
    # e.g. a woff2/jpg file that triggers handle_charref with non-integer data
    empty_soup = BeautifulSoup("", "html.parser")
    with patch.object(
        html_parser_module, "BeautifulSoup", side_effect=[ValueError("invalid literal for int()"), empty_soup]
    ):
        page2 = Html("<html></html>", "https://perdu.com/font.woff2")
    assert not page2.links


def test_malformed_base_href_is_ignored():
    # urlparse() raises ValueError("Invalid IPv6 URL") on such a base, which crashed the attack modules
    page = Html(
        '<html><head><base href="http://["></head><body><a href="page.html">link</a></body></html>',
        "http://perdu.com/blog/"
    )
    assert page.links == ["http://perdu.com/blog/page.html"]


def test_base_href_with_malformed_port_is_ignored():
    # A browser ignores a base whose port is malformed: relative links keep
    # resolving against the page URL instead of the bad base
    page = Html(
        '<html><head><base href="http://perdu.com:abc/dir/"></head><body><a href="rel.html">link</a></body></html>',
        "http://perdu.com/"
    )
    assert page.base_url is None
    assert page.links == ["http://perdu.com/rel.html"]


@pytest.mark.parametrize(
    "href, expected",
    [
        # A base relative to the page
        ("./", "http://perdu.com/shop/list/page.html"),
        ("", "http://perdu.com/shop/list/page.html"),
        ("#top", "http://perdu.com/shop/list/page.html"),
        ("app/", "http://perdu.com/shop/list/app/page.html"),
        ("../", "http://perdu.com/shop/page.html"),
        ("..", "http://perdu.com/shop/page.html"),
        # A base that is not a directory
        ("/app/index.html", "http://perdu.com/app/page.html"),
        ("http://perdu.com/app/index.php?id=1", "http://perdu.com/app/page.html"),
        ("http://perdu.com/app", "http://perdu.com/page.html"),
        ("http://perdu.com", "http://perdu.com/page.html"),
        # A base on a directory
        ("/", "http://perdu.com/page.html"),
        (" /app/ ", "http://perdu.com/app/page.html"),
        ("/a/b/..", "http://perdu.com/a/page.html"),
        ("https://perdu.com:443/app/", "https://perdu.com/app/page.html"),
        ("//cdn.perdu.com/app/", "http://cdn.perdu.com/app/page.html"),
        # Browsers refuse these as a base
        ("javascript:void(0)", "http://perdu.com/shop/list/page.html"),
        ("data:text/html,x", "http://perdu.com/shop/list/page.html"),
    ]
)
def test_base_href_is_resolved_like_browsers_do(href, expected):
    # Same results as new URL("page.html", new URL(href, page)) in Node, or without the base when it is refused
    page = Html(
        f'<html><head><base href="{href}"></head><body><a href="page.html">link</a></body></html>',
        "http://perdu.com/shop/list/index.php?id=3"
    )
    assert page.links == [expected]


def test_relative_base_href_in_extra_urls():
    page = Html('<html><head><base href="app/"></head><body></body></html>', "http://perdu.com/shop/")
    assert page.base_url == "http://perdu.com/shop/app/"
    assert list(page.extra_urls) == ["http://perdu.com/shop/app/"]


@pytest.mark.parametrize(
    "href, expected",
    [
        ("..", "http://perdu.com/shop/"),
        ("../..", "http://perdu.com/"),
        ("/a/b/..", "http://perdu.com/a/"),
        ("...", "http://perdu.com/shop/list/..."),
    ]
)
def test_link_to_parent_directory_keeps_trailing_slash(href, expected):
    page = Html(f'<html><body><a href="{href}">link</a></body></html>', "http://perdu.com/shop/list/index.php")
    assert page.links == [expected]


@pytest.mark.parametrize("src", ["http://[", "//[/x.js", "http://[::1", "//cdn.x:abc/j.js"])
def test_malformed_script_src_is_ignored(src):
    # urlparse() raises ValueError on these, which crashed the modules reading the scripts (wapp, checkpoint)
    page = Html(
        f'<html><head><script src="{src}"></script><script src="/ok.js"></script></head></html>',
        "http://perdu.com/"
    )
    assert page.scripts == ["http://perdu.com/ok.js"]


@pytest.mark.parametrize(
    "srcset, expected",
    [
        ("a.jpg 1x, b.jpg 2x", {"a.jpg", "b.jpg"}),
        ("a.jpg, b.jpg 2x", {"a.jpg", "b.jpg"}),
        ("a.jpg 1x,b.jpg 2x,,c.jpg", {"a.jpg", "b.jpg", "c.jpg"}),
        (" ,\n a.jpg\n\t300w,\n b.jpg\t600w 400h ,", {"a.jpg", "b.jpg"}),
        ("w_300,h_200/a.jpg 300w, w_600,h_400/a.jpg 600w", {"w_300,h_200/a.jpg", "w_600,h_400/a.jpg"}),
        ("a.jpg?rect=0,0,1,1, b.jpg,, c,d.jpg", {"a.jpg?rect=0,0,1,1", "b.jpg", "c,d.jpg"}),
        ("a.jpg type(x, y.jpg) 1x, b.jpg", {"a.jpg", "b.jpg"}),
        ("data:image/gif;base64,R0lGOD 1x, b.jpg 2x", {"b.jpg"}),
        ("", set()),
        (" , ", set()),
    ],
)
def test_srcset_is_split_like_browsers_do(srcset, expected):
    """https://html.spec.whatwg.org/multipage/images.html#parsing-a-srcset-attribute"""
    html = Html(f'<img srcset="{srcset}"><picture><source srcset="{srcset}"></picture>', "http://perdu.com/")
    assert set(html.extra_urls) == {f"http://perdu.com/{url}" for url in expected}
