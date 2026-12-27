import codecs

import httpx2
import pytest

from wapitiCore.net.response import Response, decode_like_a_browser, is_usable_charset

BODY = b"<html><body>You said <script>alert(1)</script></body></html>"


def make_response(charset: str, body: bytes = BODY) -> Response:
    return Response(
        httpx2.Response(
            200,
            headers={"content-type": f"text/html; charset={charset}"},
            content=body,
            request=httpx2.Request("GET", "http://perdu.com/"),
        )
    )


@pytest.mark.parametrize(
    "charset",
    [
        "bz2", "zlib", "base64", "hex", "quopri", "uu", "rot13",
        "undefined", "idna", "punycode", "unicode_escape", "raw_unicode_escape", "utf-7",
    ],
)
def test_charset_that_is_not_a_browser_text_encoding_is_ignored(charset):
    assert not is_usable_charset(charset)
    response = make_response(charset)
    assert response.content == BODY.decode()
    # Asked twice: the answer must be stable
    assert response.content == BODY.decode()


@pytest.mark.parametrize("charset", ["utf-8", "UTF-8", "iso-8859-1", "windows-1252", "utf-16", "nope", None, ""])
def test_ordinary_charsets_are_left_to_httpx(charset):
    assert is_usable_charset(charset)


def test_declared_charset_is_still_used():
    response = make_response("iso-8859-1", "<p>déjà vu</p>".encode("iso-8859-1"))
    assert response.content == "<p>déjà vu</p>"


def test_unknown_charset_falls_back_to_utf8():
    response = make_response("nope", "<p>déjà vu</p>".encode("utf-8"))
    assert response.content == "<p>déjà vu</p>"


def test_utf16_without_bom_is_read_as_little_endian():
    response = make_response("utf-16", "<p>déjà vu</p>".encode("utf-16-le"))
    assert response.content == "<p>déjà vu</p>"


def test_utf16_with_bom_is_still_decoded():
    response = make_response("utf-16", codecs.BOM_UTF16_BE + "<p>déjà vu</p>".encode("utf-16-be"))
    assert response.content == "<p>déjà vu</p>"


def test_bom_wins_over_an_ignored_charset():
    response = make_response("bz2", codecs.BOM_UTF16_LE + "<p>déjà vu</p>".encode("utf-16-le"))
    assert response.content == "<p>déjà vu</p>"


def test_meta_charset_is_used_when_the_header_is_ignored():
    body = b"<html><head><meta charset='iso-8859-1'></head><p>" + "déjà vu".encode("iso-8859-1") + b"</p></html>"
    assert "déjà vu" in make_response("hex", body).content


def test_meta_charset_that_is_not_a_text_encoding_is_ignored_too():
    body = b"<html><head><meta charset='bz2'></head><p>" + "déjà vu".encode("utf-8") + b"</p></html>"
    assert "déjà vu" in make_response("hex", body).content


def test_invalid_bytes_are_replaced():
    assert decode_like_a_browser(b"abc\xff") == "abc�"


def test_json_of_a_response_with_an_ignored_charset():
    assert make_response("bz2", b'{"a": 1}').json == {"a": 1}
