import json
import os
from subprocess import Popen
from time import sleep
import sys

import respx2
import httpx2
import pytest

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.request_repr import http_repr, curl_repr


@pytest.fixture(autouse=True)
def run_around_tests():
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    test_directory = os.path.join(base_dir, "..", "tests/data/")

    proc = Popen(["php", "-S", "127.0.0.1:65084", "-a", "-t", test_directory])  # pylint: disable=consider-using-with
    sleep(.5)
    yield
    proc.terminate()


@pytest.mark.asyncio
async def test_request_object():
    res1 = Request(
        "http://httpbin.org/post?var1=a&var2=b",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res2 = Request(
        "http://httpbin.org/post?var1=a&var2=z",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res3 = Request(
        "http://httpbin.org/post?var1=a&var2=b",
        post_params=[['post1', 'c'], ['post2', 'z']]
    )

    res4 = Request(
        "http://httpbin.org/post?var1=a&var2=b",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res5 = Request(
        "http://httpbin.org/post?var1=z&var2=b",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res6 = Request(
        "http://httpbin.org/post?var3=z&var2=b",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res7 = Request(
        "http://httpbin.org/post?var1=z&var2=b&var4=e",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res8 = Request(
        "http://httpbin.org/post?var2=d&var1=z",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res10 = Request(
        "http://httpbin.org/post?qs0",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res11 = Request(
        "http://httpbin.org/post?qs1",
        post_params=[['post1', 'c'], ['post2', 'd']]
    )

    res12 = Request(
        "http://127.0.0.1:65084/httpbin.php?qs1",
        post_params=[['post1', 'c'], ['post2', 'd']],
        file_params=[['file1', ('fname1', b'content')], ['file2', ('fname2', b'content')]]
    )

    res13 = Request("https://www.youtube.com/user/OneMinuteSilenceBand/videos")
    res14 = Request("https://www.youtube.com/user/OneMinuteSilenceBand/")
    res15 = Request("https://duckduckgo.com/")
    res16 = Request("https://duckduckgo.com/", post_params=[['q', 'Kung Fury']])
    res17 = Request("http://example.com:8080/dir/?x=3")

    res18 = Request(
        "http://httpbin.org/get?a=1",
        get_params=[['get1', 'c'], ['get2', 'd']]
    )

    assert res1 < res2
    assert res2 > res3
    assert res1 < res3
    assert res1 == res4
    assert hash(res1) == hash(res4)
    res4.link_depth = 5
    assert hash(res1) == hash(res4)
    assert res1 != res2
    assert res2 >= res1
    assert res1 <= res3
    assert res13.file_name == "videos"
    assert res10.path == "http://httpbin.org/post"
    assert res10.file_name == "post"
    # This one is important as it could break attacks on query string
    assert res10.url == "http://httpbin.org/post?qs0"
    assert res13.parent_dir == res14.url
    assert res15.is_root
    assert res15.parent_dir == res15.url
    assert res13.dir_name == res14.url
    assert res14.dir_name == res14.url
    assert res15.dir_name == res15.url
    assert res15 != res16
    query_list = [res15]
    assert res16 not in query_list
    assert res17.dir_name == "http://example.com:8080/dir/"
    assert res18.url == "http://httpbin.org/get?get1=c&get2=d"
    assert res17.hostname == "example.com"
    assert res17.netloc == "example.com:8080"
    assert res17.port == 8080
    assert res1.encoded_get_keys == res8.encoded_get_keys
    assert res17.encoded_get_keys == "x"
    assert res16.encoded_get_keys == ""
    assert res12.parameters_count == 5
    assert res12.encoded_get_keys == "qs1"
    assert res5.hash_params == res8.hash_params
    assert res7.hash_params != res8.hash_params

    assert res6 in [res6, res11]
    assert res6 not in [res11, None]
    assert res11 in [res6, res11]
    assert res11 not in [None, res6]

    json_req = Request(
        "http://127.0.0.1:65084/httpbin.php?a=b",
        post_params=json.dumps({"z": 1, "a": 2}),
        enctype="application/json"
    )

    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:65084/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(json_req)
        assert response.json["json"] == {"z": 1, "a": 2}
        assert response.json["headers"]["Content-Type"] == "application/json"
        assert response.json["form"] == []  # PHP dictionaries are array too

        response = await crawler.async_send(res12)
        assert response.json["files"]

        res19 = Request(
            "http://127.0.0.1:65084/httpbin.php?qs1",
            post_params=[['post1', 'c'], ['post2', 'd']],
            file_params=[['file1', ('fname1', b'content')], ['file2', ('fname2', b'content')]],
            enctype="multipart/form-data"
        )
        response = await crawler.async_send(res19)
        assert response.json["files"]


@pytest.mark.asyncio
@respx2.mock
async def test_redirect():
    slyfx = "http://www.slyfx.com/"
    disney = "http://www.disney.com/"

    respx2.get(slyfx).mock(return_value=httpx2.Response(301, headers={"Location": disney}, text="Back to disneyland"))
    respx2.get(disney).mock(return_value=httpx2.Response(200, text="Hello there"))

    crawler_configuration = CrawlerConfiguration(Request(slyfx))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        response = await crawler.async_send(Request(slyfx))
        assert response.url == slyfx
        assert not response.history

        # Another host: not followed unless explicitly asked for
        response = await crawler.async_send(Request(slyfx), follow_redirects=True)
        assert response.url == slyfx
        assert response.status == 301
        assert not response.history

        response = await crawler.async_send(Request(slyfx), follow_redirects=True, allow_offsite_redirects=True)
        assert response.url == disney
        assert response.history[0].url == slyfx


def test_request_headers():
    req = Request("http://perdu.com/")
    assert req.headers == httpx2.Headers()

    # Test add_header
    req.add_header("User-Agent", "Wapiti/3.x")
    assert req.headers["User-Agent"] == "Wapiti/3.x"

    # Test update_headers with a dict
    req.update_headers({"Accept-Language": "en-US", "Accept-Encoding": "gzip, deflate"})
    assert req.headers["User-Agent"] == "Wapiti/3.x"
    assert req.headers["Accept-Language"] == "en-US"
    assert req.headers["Accept-Encoding"] == "gzip, deflate"

    # Test update_headers with a list of tuples
    req.update_headers([("Connection", "keep-alive"), ("Accept", "text/html")])
    assert req.headers["Connection"] == "keep-alive"
    assert req.headers["Accept"] == "text/html"

    # Test updating an existing header with add_header
    req.add_header("User-Agent", "Mozilla/5.0")
    assert req.headers["User-Agent"] == "Mozilla/5.0"

    # Test case-insensitivity of headers
    assert req.headers["user-agent"] == "Mozilla/5.0"


@pytest.mark.parametrize(
    "request_, expected_output, sent_headers_to_set",
    [
        (
            Request("http://perdu.com/index.php?a=1"),
            '''GET /index.php?a=1 HTTP/1.1''',
            None
        ),
        (
            # Root URL with no trailing slash and no path must not crash (issue #774)
            Request("http://perdu.com"),
            '''GET / HTTP/1.1''',
            None
        ),
        (
            Request("http://perdu.com/", method="POST", post_params=[["foo", "bar"]]),
            '''POST / HTTP/1.1
    Content-Type: application/x-www-form-urlencoded

    foo=bar''',
            None
        ),
        (
            Request(
                "http://perdu.com/",
                method="POST",
                post_params=[['post1', 'c']],
                file_params=[['file1', ('fname1', b'content')]]
            ),
            '''POST / HTTP/1.1
    Content-Type: multipart/form-data; boundary=------------------------boundarystring

    ------------------------boundarystring
    Content-Disposition: form-data; name="post1"

    c
    ------------------------boundarystring
    Content-Disposition: form-data; name="file1"; filename="fname1"

    content
    ------------------------boundarystring--''',
            None
        ),
        (
            Request(
                "http://perdu.com/",
                method="POST",
                post_params=json.dumps({"a": 1}),
                enctype="application/json"
            ),
            '''POST / HTTP/1.1
    Content-Type: application/json

    {"a": 1}''',
            None
        ),
        (
            Request("http://perdu.com/", headers={"User-Agent": "Wapiti"}),
            '''GET / HTTP/1.1
    user-agent: Wapiti''',
            None
        ),
        (
            Request("http://perdu.com/", headers={"User-Agent": "Wapiti"}),
            '''GET / HTTP/1.1
    user-agent: Custom''',
            httpx2.Headers({"User-Agent": "Custom"})
        ),
        (
            # The request line is the one that is sent: dot segments kept, unsafe characters encoded
            Request("http://perdu.com/cgi-bin/../a b?q=a+b&x=%ZZ&&y=\u00e9"),
            '''GET /cgi-bin/../a%20b?q=a+b&x=%ZZ&&y=%C3%A9 HTTP/1.1''',
            None
        ),
        (
            # The Content-Type header that was sent is not repeated
            Request("http://perdu.com/", method="POST", post_params="a=b+c&d=%26"),
            '''POST / HTTP/1.1
    host: perdu.com
    content-type: application/x-www-form-urlencoded; charset=utf-8

    a=b+c&d=%26''',
            httpx2.Headers({"Host": "perdu.com", "Content-Type": "application/x-www-form-urlencoded; charset=utf-8"})
        ),
        (
            Request("http://perdu.com/", method="POST", post_params="<a/>", enctype="text/xml"),
            '''POST / HTTP/1.1
    content-type: text/xml

    <a/>''',
            httpx2.Headers({"Content-Type": "text/xml"})
        ),
        (
            # The parts are separated by the boundary that was sent
            Request(
                "http://perdu.com/",
                method="POST",
                post_params=[["post1", "c"]],
                file_params=[["file1", ("pix.gif", b"GIF89a", "image/gif")]]
            ),
            '''POST / HTTP/1.1
    content-type: multipart/form-data; boundary=abcd1234

    --abcd1234
    Content-Disposition: form-data; name="post1"

    c
    --abcd1234
    Content-Disposition: form-data; name="file1"; filename="pix.gif"
    Content-Type: image/gif

    GIF89a
    --abcd1234--''',
            httpx2.Headers({"Content-Type": "multipart/form-data; boundary=abcd1234"})
        ),
    ]
)
def test_http_repr(request_, expected_output, sent_headers_to_set):
    if sent_headers_to_set:
        request_.set_sent_headers(sent_headers_to_set)
    output = http_repr(request_).strip()
    assert output == expected_output


@pytest.mark.parametrize(
    "request_, expected_output",
    [
        (
            Request("http://perdu.com/index.php?a=1"),
            'curl "http://perdu.com/index.php?a=1"'
        ),
        (
            Request("http://perdu.com/", referer="http://google.com/"),
            'curl "http://perdu.com/" -e "http://google.com/"'
        ),
        (
            Request("http://perdu.com/", method="POST", post_params=[["foo", "bar"]]),
            'curl "http://perdu.com/" -d "foo=bar"'
        ),
        (
            Request(
                "http://perdu.com/",
                method="POST",
                post_params=[["foo", "bar"]],
                file_params=[["file", ("test.txt", b"content")]]
            ),
            r'curl "http://perdu.com/" --form-string "foo=bar" -F "file=@your_local_file;filename=\"test.txt\""'
        ),
        (
            # curl must not read the values as local files or as options
            Request(
                "http://perdu.com/",
                method="POST",
                post_params=[["foo", "<script>"], ["bar", "@a;type=b"]],
                file_params=[["file", ('a";env;\\', b"content")]]
            ),
            'curl "http://perdu.com/" --form-string "foo=<script>" --form-string "bar=@a;type=b" '
            r'-F "file=@your_local_file;filename=\"a\\\";env;\\\\\""'
        ),
        (
            # Same for the names of the fields, which the target chooses
            Request(
                "http://perdu.com/",
                method="POST",
                file_params=[["x=@/etc/passwd;a", ("pix.gif", b"content")]]
            ),
            r'curl "http://perdu.com/" -F "x%3D@/etc/passwd;a=@your_local_file;filename=\"pix.gif\""'
        ),
        (
            # Same for a raw body, as sent by a script of the page
            Request("http://perdu.com/", method="POST", post_params=b"@/etc/passwd"),
            'curl "http://perdu.com/" --data-raw "@/etc/passwd"'
        ),
        (
            # The Content-Type header may come from a script of the page too
            Request("http://perdu.com/", method="POST", post_params="abc", enctype='text/plain;"; id; echo "$(id)`id`'),
            r'curl "http://perdu.com/" -H "Content-Type: text/plain;\"; id; echo \"\$(id)\`id\`" --data-binary @payload_file'
        ),
        (
            # No raw line break: an interactive bash replaces a line starting with ^ from its history
            Request("http://perdu.com/", post_params=[["a", "b\n^curl^x^!"]], enctype="multipart/form-data"),
            '''curl "http://perdu.com/" --form-string "a=b"$'\\x0a'"^curl^x^"'!'""'''
        ),
        (
            # One request only
            Request("http://perdu.com/?a={x,y}&b=[1-3]"),
            'curl "http://perdu.com/?a={x,y}&b=[1-3]" --globoff'
        ),
        (
            # Encoded dot segments are resolved by curl too
            Request("http://perdu.com/a/%2E%2e/b"),
            'curl "http://perdu.com/a/%2E%2e/b" --path-as-is'
        ),
        (
            Request("http://perdu.com/a/%2e%2ex/.b?c=/../"),
            'curl "http://perdu.com/a/%2e%2ex/.b?c=/../"'
        ),
        (
            Request("http://perdu.com/", method="PUT", post_params="{}", enctype="application/json"),
            'curl "http://perdu.com/" -X "PUT" -H "Content-Type: application/json" --data-binary @payload_file'
        ),
        (
            Request("http://perdu.com/", method="POST"),
            'curl "http://perdu.com/" -d ""'
        ),
        (
            Request("http://perdu.com/", method="PATCH"),
            'curl "http://perdu.com/" -X "PATCH" -d ""'
        ),
        (
            Request("http://perdu.com/", method="DELETE"),
            'curl "http://perdu.com/" -X "DELETE"'
        ),
        (
            Request("http://perdu.com/", method="HEAD"),
            'curl "http://perdu.com/" --head'
        ),
        (
            # A script of the page may choose the method, where some special characters are allowed
            Request("http://perdu.com/", method="A`id`$B"),
            r'curl "http://perdu.com/" -X "A\`id\`\$B"'
        ),
        (
            Request(
                "http://perdu.com/",
                method="POST",
                post_params=json.dumps({"a": 1}),
                enctype="application/json"
            ),
            'curl "http://perdu.com/" -H "Content-Type: application/json" --data-binary @payload_file'
        ),
        (
            # Same request line as the one Wapiti sends
            Request("http://perdu.com:8080/cgi-bin/../a b?q=a+b&x=%ZZ&&y=\u00e9"),
            'curl "http://perdu.com:8080/cgi-bin/../a%20b?q=a+b&x=%ZZ&&y=%C3%A9" --path-as-is'
        ),
        (
            Request("http://perdu.com/login", method="POST", post_params="a=b+c&d=%26"),
            'curl "http://perdu.com/login" -d "a=b+c&d=%26"'
        ),
    ]
)
def test_curl_repr(request_, expected_output):
    assert curl_repr(request_) == expected_output


@pytest.mark.parametrize(
    "url, target",
    [
        ("http://perdu.com", b"/"),
        ("http://perdu.com//", b"//"),
        ("http://perdu.com////wp-content/readme.txt", b"////wp-content/readme.txt"),
        ("http://perdu.com/a//b/;x=1?c=d", b"/a//b/;x=1?c=d"),
        ("http://perdu.com/a;x=1;y", b"/a;x=1;y"),
    ]
)
def test_target_keeps_the_path_as_given(url, target):
    assert Request(url).target == target


def test_requests_differing_by_their_fragment():
    first = Request("http://perdu.com/#a")
    second = Request("http://perdu.com/#b")
    # == and != must agree
    assert not first == second  # pylint: disable=unneeded-not
    assert first != second
    assert not Request("http://perdu.com/?a=b+c") != Request("http://perdu.com/?a=b%20c")  # pylint: disable=unneeded-not


def test_bytes_body():
    # Valid UTF-8: the same request as the one made from the string
    request = Request("http://perdu.com/", method="POST", post_params="a=é&b=c".encode())
    assert request == Request("http://perdu.com/", method="POST", post_params="a=é&b=c")
    assert request.body == "a=é&b=c"
    assert request.body_bytes == b"a=\xc3\xa9&b=c"

    # Not valid UTF-8: the bytes are what is sent, the strings are a view
    request = Request("http://perdu.com/", method="POST", post_params=b"a=\xe9&b=c")
    assert request.body_bytes == b"a=\xe9&b=c"
    assert request.body == "a=�&b=c"
    assert request.post_params == [["a", "�"], ["b", "c"]]

    # A list of parameters and a multipart request
    assert Request("http://perdu.com/", method="POST", post_params=[["a", "b c"]]).body_bytes == b"a=b+c"
    assert Request("http://perdu.com/", post_params=[["a", "b"]], enctype="multipart/form-data").body_bytes is None


def test_attacking_a_bytes_body_keeps_the_other_bytes():
    request = Request("http://perdu.com/", method="POST", post_params=b"a=\xe9&b=c&d=\xff\x00")
    mutated = request.with_param("POST", 1, "x y'")
    assert mutated.body_bytes == b"a=\xe9&b=x+y%27&d=\xff\x00"
    assert mutated.post_params == [["a", "�"], ["b", "x y'"], ["d", "�\x00"]]

    # Attacking the query string leaves the body alone
    binary = Request("http://perdu.com/?q=1", method="POST", post_params=b"\xff\xfe", enctype="application/x-bin")
    assert binary.with_param("GET", 0, "z").body_bytes == b"\xff\xfe"
    assert binary.with_body("{}").body_bytes == b"{}"


@pytest.mark.parametrize(
    "url",
    [
        "http://perdu.com:99999/x",
        "http://perdu.com:abc/x",
        "http://perdu.com: 80/x",
        "http://perdu.com:\u0668\u0660/x",
    ],
)
def test_request_rejects_a_malformed_port(url):
    # Such a URL cannot be requested: Request must not build an object whose
    # url keeps the malformed port while port falls back to the default
    with pytest.raises(ValueError):
        Request(url)
