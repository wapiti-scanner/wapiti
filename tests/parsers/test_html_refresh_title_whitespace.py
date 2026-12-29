import pytest

from wapitiCore.net import make_absolute
from wapitiCore.parsers.html_parser import Html


def refresh(content: str) -> list[str]:
    html = Html(f'<meta http-equiv="refresh" content="{content}">', "http://a.com/d/")
    return html.html_redirections


def test_refresh_without_target_does_not_crash():
    assert refresh("0;url=") == []


@pytest.mark.parametrize(
    "content, expected",
    [
        ("0; URL = /x", ["http://a.com/x"]),
        ("0; url='/x' ", ["http://a.com/x"]),
        ("0; url='/x", ["http://a.com/x"]),
        ("0; url=a.php?x=1;y=2", ["http://a.com/d/a.php?x=1;y=2"]),
        ("5", []),
        # "url=" is optional, and only read right after the time
        ("0; /x", ["http://a.com/x"]),
        ("0 x", ["http://a.com/d/x"]),
        (" 0.5 , '/x' y", ["http://a.com/x"]),
        ("0; /go?url=/x", ["http://a.com/go?url=/x"]),
        ("0; url=/go?url=/x", ["http://a.com/go?url=/x"]),
        ("0; ", []),
        ("0/x", []),
        ("0\n;\t/x", ["http://a.com/x"]),
        # Browsers remove the newlines of a URL, they don't end it
        ("0; url=/x\n/y", ["http://a.com/x/y"]),
        # Browsers ignore it without a time, the URL is still worth a visit
        ("url=/x", ["http://a.com/x"]),
        ("URL=/x", ["http://a.com/x"]),
    ],
)
def test_refresh_target_forms(content, expected):
    assert refresh(content) == expected


def test_title_without_head():
    assert Html("<title>Hello</title><p>x</p>", "http://a.com/").title == "Hello"


def test_favicon_and_redirect_urls_ignore_surrounding_spaces():
    html = Html('<link rel="icon" href=" /f.ico ">', "http://a.com/d/")
    assert html.favicon_url == "http://a.com/f.ico"
    assert make_absolute("http://a.com/x/y", " ./z ") == "http://a.com/x/z"
