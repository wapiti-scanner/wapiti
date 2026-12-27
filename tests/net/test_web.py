import httpx2
import pytest

from wapitiCore.net.response import Response, detail_response
from wapitiCore.net import Request
from wapitiCore.net.request_repr import shell_escape
from wapitiCore.net.web import is_valid_url, urlparse


def test_detail_response():
    response = Response(
        httpx2.Response(
            200,
            headers=httpx2.Headers([["foo", "bar"]]),
            content=b"body"
        ),
        url="http://perdu.com/"
    )

    detailed_response = detail_response(response)

    assert detailed_response["status_code"] == 200
    assert detailed_response["body"] == "body"
    assert ("foo", "bar") in detailed_response["headers"]  # Content-Length is present too

    detailed_response_1 = detail_response(response, 1)
    assert detailed_response_1["status_code"] == 200
    assert "body" not in detailed_response_1
    assert "headers" not in detailed_response_1


@pytest.mark.parametrize("url,expected", [
    # URLs valides
    ("http://example.com", True),
    ("https://example.com", True),
    ("http://sub.example.com:8080", True),
    ("https://localhost:3000", True),
    # URLs invalides
    ("ftp://example.com", False),
    ("http://", False),
    ("example.com", False),
    ("", False),
    ("http://example.com:777777777", False),
])
def test_is_valid_url(url, expected):
    """Test paramétré pour is_valid_url"""
    assert is_valid_url(url) == expected


def test_shell_escape_various_cases():
    """
    Tests the shell_escape function with various input cases.
    """
    assert shell_escape("hello world") == "hello world"
    assert shell_escape("") == ""
    assert shell_escape("123abcXYZ") == "123abcXYZ"
    assert shell_escape("test/path/file.txt") == "test/path/file.txt"

    assert shell_escape("\\") == "\\\\"
    assert shell_escape('"') == '\\"'
    assert shell_escape("$") == "\\$"
    assert shell_escape("!") == "\"'!'\""
    assert shell_escape("`") == "\\`"

    assert shell_escape(r"C:\path") == r"C:\\path"
    assert shell_escape('He said "hello"') == 'He said \\"hello\\"'
    assert shell_escape("$HOME") == "\\$HOME"
    assert shell_escape("Hello!") == "Hello\"'!'\""
    assert shell_escape("`command`") == "\\`command\\`"

    input_string_mixed = r'This is a "test" with \backslashes, $dollars, !exclamations, and `backticks`.'
    expected_string_mixed = (
        r'''This is a \"test\" with \\backslashes, \$dollars, "'!'"exclamations, and \`backticks\`.'''
    )
    assert shell_escape(input_string_mixed) == expected_string_mixed

    assert shell_escape(r'\"$!') == r'''\\\"\$"'!'"'''
    assert shell_escape('``!!$$') == r'''\`\`"'!'""'!'"\$\$'''
    assert shell_escape('!!!!') == "\"'!'\"" * 4
    assert shell_escape(r'!"$') == "\"'!'\"" + r'\"\$'
    assert shell_escape("a\n^b^c^\r\n\x1b[201~d\x9b") == r'''a"$'\x0a'"^b^c^"$'\x0d\x0a\x1b'"[201~d"$'\xc2\x9b'"'''
    assert shell_escape("é ✓") == "é ✓"
    assert shell_escape(r'`text`') == r'\`text\`'


def test_urlparse_standard():
    result = urlparse("http://example.com/path?q=1")
    assert result.netloc == "example.com"
    assert result.hostname == "example.com"
    assert result.path == "/path"


def test_urlparse_with_port():
    result = urlparse("http://example.com:8080/path")
    assert result.netloc == "example.com:8080"
    assert result.port == 8080


def test_urlparse_hostname_lowercased():
    result = urlparse("http://EXAMPLE.COM/path")
    assert result.netloc == "example.com"


def test_urlparse_with_credentials():
    result = urlparse("http://user:pass@example.com/path")
    assert result.netloc == "user:pass@example.com"
    assert result.username == "user"
    assert result.password == "pass"


def test_urlparse_ipv6_no_port():
    result = urlparse("http://[::1]/path")
    assert result.netloc == "[::1]"
    assert result.hostname == "::1"


def test_urlparse_ipv6_with_port():
    result = urlparse("http://[::1]:8080/path")
    assert result.netloc == "[::1]:8080"
    assert result.hostname == "::1"
    assert result.port == 8080


@pytest.mark.parametrize("url", ["http://[::1]a/", "http://a[::1]b/", "http://a[::1", "http://user@a[v1.x]/", "http://["])
def test_urlparse_refuses_misplaced_brackets(url):
    # The standard library accepts some of them, depending on the version of Python, and gives a host in the middle
    with pytest.raises(ValueError):
        urlparse(url)


def test_urlparse_keeps_the_brackets_of_any_address():
    # Without them, [v1.x] was the domain v1.x
    assert urlparse("http://[v1.x]:8080/path").netloc == "[v1.x]:8080"
    assert urlparse("http://user:pass@[v1.x]/path").netloc == "user:pass@[v1.x]"


def test_urlparse_ipv6_full_address():
    result = urlparse("http://[2001:db8::1]:443/path")
    assert result.netloc == "[2001:db8::1]:443"
    assert result.hostname == "2001:db8::1"
    assert result.port == 443


def test_request_body():
    # Parameters given as a list are encoded like an HTML form, values of any type included
    request = Request(
        "http://perdu.com/", post_params=[["a", "b c"], ["on", True], ["off", False], ["n", 1], ["f", None]]
    )
    assert request.body == request.encoded_data == "a=b+c&on=true&off=false&n=1&f"

    # A string is the wire form: kept as is, the parameters being its decoded view
    request = Request("http://perdu.com/", method="POST", post_params="a=b+c&&=x&e=&f&g=%E9%ZZ")
    assert request.body == "a=b+c&&=x&e=&f&g=%E9%ZZ"
    assert request.post_params == [["a", "b c"], ["", "x"], ["e", ""], ["f", None], ["g", "�%ZZ"]]

    request = Request("http://perdu.com/", method="POST", post_params="<a/>", enctype="text/xml")
    assert request.body == request.post_params == "<a/>"

    assert Request("http://perdu.com/").body == ""
    assert Request("http://perdu.com/", method="POST").body == ""

    # The body of a multipart request is built by the HTTP library
    request = Request("http://perdu.com/", method="POST", post_params="a=b&c", enctype="multipart/form-data")
    assert request.body is None
    assert request.post_params == [["a", "b"], ["c", None]]
    assert request.encoded_data == "a=b&c"
