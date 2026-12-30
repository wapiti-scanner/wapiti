from http.cookiejar import Cookie, CookieJar
from tempfile import NamedTemporaryFile
import subprocess
import os
import sys
import json
import urllib.request
from urllib.parse import parse_qsl, urlparse
from unittest.mock import patch

import pytest
import respx
import httpx

from wapitiCore.controller.exceptions import InvalidOptionValue
from wapitiCore.main.getcookie import args_to_crawlerconfiguration, build_parser, getcookie_main, interactive_login, \
    save_cookies
from wapitiCore.net import Request
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net.jsoncookie import JsonCookie
from wapitiCore.net.cookies import headless_cookies_to_cookiejar

REMEMBER_ME = '<input type="hidden" name="remember" value="0"><input type="checkbox" name="remember" value="1">'


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_no_form():
    with NamedTemporaryFile("w") as json_fd:
        url = "https://www.amylandthesniffers.com/welcome/"
        respx.get(url).mock(
            return_value=httpx.Response(
                200,
                headers=[
                    ("set-cookie", "foo=bar; Path=/"),
                    ("set-cookie", "dead=beef; Path=/welcome/")
                ]
            )
        )

        await getcookie_main(["-u", "https://www.amylandthesniffers.com/welcome/", "-c", json_fd.name])

        with open(json_fd.name, encoding="utf-8") as f:
            data = json.load(f)
        assert data == {
            '.www.amylandthesniffers.com': {
                '/': {
                    'foo': {
                        'expires': None,
                        'port': None,
                        'secure': False,
                        'value': 'bar',
                        'version': 0
                    }
                },
                '/welcome/': {
                    'dead': {
                        'expires': None,
                        'port': None,
                        'secure': False,
                        'value': 'beef',
                        'version': 0
                    }
                }
            }
        }


@pytest.mark.asyncio
@respx.mock
@patch("wapitiCore.main.getcookie.getpass", return_value="letmein")
@patch("builtins.input", side_effect=["0", "bob"])  # Mock calls to input()
async def test_getcookie_fill_one_form(_, __):
    with NamedTemporaryFile("w") as json_fd:
        url = "https://www.vboysstockholm.com/welcome/"
        respx.get(url).mock(
            return_value=httpx.Response(
                200,
                headers=[
                    ("set-cookie", "foo=bar; Path=/"),
                ],
                content=(
                    "<html><body>"
                    "<form method='POST' action='/login.php'>"
                    "<input type='text' name='username' />"
                    "<input type='password' name='passwd' />"
                    "</form>"
                )
            )
        )

        respx.post(
            "https://www.vboysstockholm.com/login.php",
            data={"username": "bob", "passwd": "letmein"}
        ).mock(
            return_value=httpx.Response(
                200,
                headers=[
                    ("set-cookie", "dead=beef; Path=/")
                ],
                content="Login is successful"
            )
        )

        await getcookie_main(["-u", "https://www.vboysstockholm.com/welcome/", "-c", json_fd.name])

        with open(json_fd.name, encoding="utf-8") as f:
            data = json.load(f)
        assert data == {
            '.www.vboysstockholm.com': {
                '/': {
                    'foo': {
                        'expires': None,
                        'port': None,
                        'secure': False,
                        'value': 'bar',
                        'version': 0,
                    },
                    'dead': {
                        'expires': None,
                        'port': None,
                        'secure': False,
                        'value': 'beef',
                        'version': 0,
                    }
                }
            }
        }


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_raw_credentials():
    with NamedTemporaryFile("w") as json_fd:
        url = "https://0xdf.gitlab.io/authenticate"
        respx.get(url).mock(return_value=httpx.Response(200))

        respx.post(
            url,
            json={"username": "ctf", "passwd": "good4u"},
            headers={"Content-Type": "application/json"},
        ).mock(
            return_value=httpx.Response(
                200,
                headers=[
                    ("set-cookie", "auth=true; Path=/")
                ],
                content="Login is successful"
            )
        )

        await getcookie_main(
            [
                "-u", "https://0xdf.gitlab.io/authenticate",
                "-c", json_fd.name,
                "--form-data", """{"username": "ctf", "passwd": "good4u"}""",
                "--form-enctype", "application/json"
            ]
        )

        with open(json_fd.name, encoding="utf-8") as f:
            data = json.load(f)
        assert data == {
            '.0xdf.gitlab.io': {
                '/': {
                    'auth': {
                        'expires': None,
                        'port': None,
                        'secure': False,
                        'value': 'true',
                        'version': 0
                    }
                }
            }
        }


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_basic_auth():
    with NamedTemporaryFile("w") as json_fd:
        url = "https://lundberg.github.io/respx/guide/"
        respx.get(url).mock(return_value=httpx.Response(200))

        await getcookie_main(["-u", url, "-c", json_fd.name, "--auth-user", "john", "--auth-password", "doe"])

        assert "Authorization" in respx.calls.last.request.headers
        assert respx.calls.last.request.headers["Authorization"] == "Basic am9objpkb2U="


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_unreachable_page(tmp_path, caplog):
    """A page that cannot be fetched ends with an error message, not a traceback, and no file is written."""
    url = "https://unreachable.wapiti.test/login"
    respx.get(url).mock(side_effect=httpx.ConnectError("Connection refused"))
    cookie_file = tmp_path / "cookies.json"

    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", url, "-c", str(cookie_file)])

    assert exc_info.value.code == 1
    assert "Unable to fetch" in caplog.text
    assert not cookie_file.exists()


@pytest.mark.asyncio
@respx.mock
@patch("builtins.input", side_effect=EOFError)
async def test_getcookie_interactive_without_input(_, tmp_path, caplog):
    """Interactive mode with no terminal to answer (closed stdin) stops cleanly and keeps the file untouched."""
    url = "https://noinput.wapiti.test/"
    respx.get(url).mock(
        return_value=httpx.Response(
            200,
            headers=[("set-cookie", "foo=bar; Path=/")],
            content="<form method='POST' action='/login'><input name='user'></form>",
        )
    )
    cookie_file = tmp_path / "cookies.json"
    cookie_file.write_text('{".other.test": {}}', encoding="utf-8")

    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", url, "-c", str(cookie_file)])

    assert exc_info.value.code == 1
    assert "--form-data" in caplog.text
    assert json.loads(cookie_file.read_text(encoding="utf-8")) == {".other.test": {}}


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_no_form_warns(tmp_path, caplog, capsys):
    """Without any form the operator is told so, the cookies set by the page are kept and their values not shown."""
    url = "https://noform.wapiti.test/"
    respx.get(url).mock(return_value=httpx.Response(200, headers=[("set-cookie", "session=s3cr3t; Path=/")]))
    cookie_file = tmp_path / "cookies.json"

    # No path in the URL: the root path is used, as wapiti does
    await getcookie_main(["-u", "https://noform.wapiti.test", "-c", str(cookie_file)])

    assert "No form found" in caplog.text
    saved = json.loads(cookie_file.read_text(encoding="utf-8"))
    assert saved[".noform.wapiti.test"]["/"]["session"]["value"] == "s3cr3t"
    output = capsys.readouterr().out
    assert "session" in output
    assert "s3cr3t" not in output


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args",
    [
        ["--auth-user", "john"],
        ["--auth-password", "doe"],
    ],
)
async def test_getcookie_invalid_auth_options(extra_args, tmp_path, caplog):
    """Incomplete HTTP credentials are reported as an invalid option, not as a traceback."""
    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", "https://auth.wapiti.test/", "-c", str(tmp_path / "cookies.json"), *extra_args])

    assert exc_info.value.code == 2
    assert "Invalid argument for option" in caplog.text


@pytest.mark.asyncio
async def test_getcookie_invalid_url(tmp_path, caplog):
    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", "not-a-url", "-c", str(tmp_path / "cookies.json")])

    assert exc_info.value.code == 2
    assert "Invalid base URL" in caplog.text


async def run_interactive(tmp_path, page: str, answers: list, password: str = ""):
    """Run getcookie on page with the given answers and return the request sent for the chosen form."""
    url = "https://forms.wapiti.test/"
    respx.get(url).mock(return_value=httpx.Response(200, content=page))
    sent = respx.route(host="forms.wapiti.test").mock(
        return_value=httpx.Response(200, headers=[("set-cookie", "session=abc; Path=/")])
    )
    with patch("builtins.input", side_effect=answers), \
            patch("wapitiCore.main.getcookie.getpass", return_value=password) as mocked_getpass:
        await getcookie_main(["-u", url, "-c", str(tmp_path / "cookies.json")])

    return sent.calls.last.request, mocked_getpass


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_get_form(tmp_path):
    """The fields of a GET form are asked and sent in the query string."""
    page = "<form action='/auth' method='get'><input name='user'><input type='password' name='pin'></form>"
    request, _ = await run_interactive(tmp_path, page, ["0", "bob"], password="1234")

    assert request.method == "GET"
    assert request.url.path == "/auth"
    assert dict(request.url.params) == {"user": "bob", "pin": "1234"}


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_keeps_hidden_fields_and_no_made_up_password(tmp_path):
    """A hidden field keeps the value of the page without asking, an empty password is not given a made-up value."""
    page = (
        "<form action='/login' method='post'>"
        "<input type='hidden' name='csrf' value='t0k3n'>"
        "<input name='user'><input type='password' name='pass'>"
        "</form>"
    )
    request, mocked_getpass = await run_interactive(tmp_path, page, ["0", "bob"])

    assert mocked_getpass.call_args.args[0] == "pass : "
    assert request.method == "POST"
    assert request.content == b"csrf=t0k3n&user=bob&pass="


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_multipart_form_with_file(tmp_path):
    """A multipart form is sent as multipart, with the file chosen by the operator."""
    upload = tmp_path / "avatar.png"
    upload.write_bytes(b"PNGDATA")
    page = (
        "<form action='/login' method='post' enctype='multipart/form-data'>"
        "<input name='user'><input type='file' name='avatar'>"
        "</form>"
    )
    request, _ = await run_interactive(tmp_path, page, ["0", "bob", str(upload)])

    assert request.headers["content-type"].startswith("multipart/form-data")
    body = request.content
    assert b'name="user"' in body and b"bob" in body
    assert b'filename="avatar.png"' in body and b"PNGDATA" in body


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_unknown_enctype(tmp_path):
    """Like a browser, a form with an enctype browsers do not know is sent urlencoded."""
    page = "<form action='/login' method='post' enctype='application/json'><input name='user'></form>"
    request, _ = await run_interactive(tmp_path, page, ["0", "bob"])

    assert request.headers["content-type"] == "application/x-www-form-urlencoded"
    assert request.content == b"user=bob"


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_skips_forms_without_fields(tmp_path):
    """A form without any field sending a value is not offered (it used to end in an IndexError)."""
    page = (
        "<form action='/js'><button type='button'>Menu</button></form>"
        "<form action='/login' method='post'><input name='user'></form>"
    )
    request, _ = await run_interactive(tmp_path, page, ["0", "bob"])

    assert request.url.path == "/login"


LOGIN_PAGE = (
    "<form action='/login' method='post'>"
    "<input type='hidden' name='csrf' value='t0k3n'>"
    "<input type='text' name='username'><input type='password' name='password'>"
    "</form>"
)


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_form_credentials(tmp_path, capsys):
    """--form-user/--form-password log in through the login form of -u, without asking anything."""
    url = "https://login.wapiti.test/"
    respx.get(url).mock(
        return_value=httpx.Response(200, headers=[("set-cookie", "pre=1; Path=/")], content=LOGIN_PAGE)
    )
    login = respx.post("https://login.wapiti.test/login").mock(
        return_value=httpx.Response(
            200,
            headers=[("set-cookie", "session=abc; Path=/")],
            content="<a href='/logout.php'>Logout</a>",
        )
    )
    cookie_file = tmp_path / "cookies.json"

    with patch("builtins.input", side_effect=AssertionError("no question expected")):
        await getcookie_main(["-u", url, "-c", str(cookie_file), "--form-user", "bob", "--form-password", "s3cr3t"])

    assert login.calls.last.request.content == b"csrf=t0k3n&username=bob&password=s3cr3t"
    saved = json.loads(cookie_file.read_text(encoding="utf-8"))[".login.wapiti.test"]["/"]
    assert set(saved) == {"pre", "session"}
    output = capsys.readouterr().out
    assert "Login success" in output
    assert "https://login.wapiti.test/logout.php" in output


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_form_credentials_with_form_url(tmp_path, caplog):
    """--form-url gives the login page when it is not -u, an unconfirmed login is reported."""
    respx.get("https://login.wapiti.test/account/login").mock(return_value=httpx.Response(200, content=LOGIN_PAGE))
    respx.post("https://login.wapiti.test/login").mock(
        return_value=httpx.Response(200, headers=[("set-cookie", "session=abc; Path=/")], content="Welcome")
    )
    cookie_file = tmp_path / "cookies.json"

    await getcookie_main([
        "-u", "https://login.wapiti.test/",
        "-c", str(cookie_file),
        "--form-user", "bob",
        "--form-password", "s3cr3t",
        "--form-url", "https://login.wapiti.test/account/login",
    ])

    assert "login could not be confirmed" in caplog.text
    assert "session" in json.loads(cookie_file.read_text(encoding="utf-8"))[".login.wapiti.test"]["/"]


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_form_script(tmp_path):
    """--form-script runs the authentication plugin and saves the cookies it obtained."""
    script = tmp_path / "auth.py"
    script.write_text(
        "from wapitiCore.net.crawler import AsyncCrawler\n"
        "from wapitiCore.net import Request\n\n"
        "async def run(crawler_configuration, form_credential, headless):\n"
        "    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:\n"
        "        await crawler.async_send(Request('https://script.wapiti.test/sso', method='POST',\n"
        "                                         post_params=[['user', form_credential.username]]))\n"
        "        crawler_configuration.cookies = crawler.cookie_jar\n",
        encoding="utf-8",
    )
    sso = respx.post("https://script.wapiti.test/sso").mock(
        return_value=httpx.Response(200, headers=[("set-cookie", "token=xyz; Path=/")])
    )
    cookie_file = tmp_path / "cookies.json"

    await getcookie_main([
        "-u", "https://script.wapiti.test/",
        "-c", str(cookie_file),
        "--form-script", str(script),
        "--form-user", "bob",
        "--form-password", "s3cr3t",
    ])

    assert sso.calls.last.request.content == b"user=bob"
    assert "token" in json.loads(cookie_file.read_text(encoding="utf-8"))[".script.wapiti.test"]["/"]


@pytest.mark.asyncio
async def test_getcookie_side_file_failure(tmp_path, caplog):
    """A failed login with a side file stops without writing the cookie file."""
    cookie_file = tmp_path / "cookies.json"
    with patch("wapitiCore.main.getcookie.authenticate_with_side_file", return_value=None):
        with pytest.raises(SystemExit) as exc_info:
            await getcookie_main(["-u", "https://side.wapiti.test/", "-c", str(cookie_file), "-sf", "login.side"])

    assert exc_info.value.code == 1
    assert "side file failed" in caplog.text
    assert not cookie_file.exists()


@pytest.mark.parametrize(
    "extra_args, timeout, secure",
    [
        ([], 10.0, False),
        (["-t", "3.5", "--verify-ssl", "1"], 3.5, True),
    ],
)
def test_getcookie_connection_options(extra_args, timeout, secure):
    args = build_parser().parse_args(["-u", "https://x.wapiti.test/", "-c", "cookies.json", *extra_args])
    configuration = args_to_crawlerconfiguration(args)
    assert configuration.timeout == timeout
    assert configuration.secure is secure


@pytest.mark.parametrize(
    "proxy, expected",
    [
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080/"),
        ("https://proxy.wapiti.test", "https://proxy.wapiti.test/"),
        ("http://user:pass@127.0.0.1:8080", "http://user:pass@127.0.0.1:8080/"),
        ("http://[::1]:8080", "http://[::1]:8080/"),
        ("HTTP://127.0.0.1:8080", "http://127.0.0.1:8080/"),
        ("socks://127.0.0.1:1080", "socks5://127.0.0.1:1080/"),
        ("socks5://127.0.0.1:9050/", "socks5://127.0.0.1:9050/"),
        ("socks5h://127.0.0.1:9050", "socks5://127.0.0.1:9050/"),
    ],
)
def test_getcookie_proxy_accepted(proxy, expected):
    """http(s), socks and socks5h proxies are kept, socks5h is handled like socks5."""
    args = build_parser().parse_args(["-u", "https://x.wapiti.test/", "-c", "cookies.json", "-p", proxy])
    configuration = args_to_crawlerconfiguration(args)
    assert configuration.proxy == expected


@pytest.mark.parametrize(
    "proxy",
    [
        "127.0.0.1:8080",
        "ftp://127.0.0.1:8080",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:0",
        "http://127.0.0.1:abc",
        "http://",
        "http://:8080",
        "http://exa mple.com:8080",
        "",
    ],
)
def test_getcookie_proxy_rejected(proxy):
    """An unusable -p/--proxy is refused instead of being silently ignored."""
    args = build_parser().parse_args(["-u", "https://x.wapiti.test/", "-c", "cookies.json", "-p", proxy])
    with pytest.raises(InvalidOptionValue, match="-p/--proxy"):
        args_to_crawlerconfiguration(args)


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("proxy", ["127.0.0.1:8080", "ftp://127.0.0.1:8080"])
async def test_getcookie_invalid_proxy_sends_nothing(tmp_path, proxy, caplog):
    """A refused proxy stops wapiti-getcookie before the login page is requested directly."""
    cookie_file = tmp_path / "cookies.json"
    respx.route().mock(return_value=httpx.Response(200))

    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", "https://direct.wapiti.test/", "-c", str(cookie_file), "-p", proxy])

    assert exc_info.value.code == 2
    assert "Invalid argument for option -p/--proxy" in caplog.text
    assert respx.calls.call_count == 0
    assert not cookie_file.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args",
    [
        ["--form-user", "bob"],
        ["--form-password", "s3cr3t"],
    ],
)
async def test_getcookie_invalid_form_options(extra_args, tmp_path, caplog):
    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", "https://form.wapiti.test/", "-c", str(tmp_path / "cookies.json"), *extra_args])

    assert exc_info.value.code == 2
    assert "Invalid argument for option" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "option, login_url",
    [
        (["--browser-login"], "https://browser.wapiti.test/"),
        (["--browser-login", "https://sso.wapiti.test/login"], "https://sso.wapiti.test/login"),
    ],
)
async def test_getcookie_browser_login(tmp_path, option, login_url):
    """The cookies of the browser are saved, the window opens on the target URL when no URL is given."""
    cookie_file = tmp_path / "cookies.json"

    async def fake_login(configuration, url, target_url):
        assert (url, target_url) == (login_url, "https://browser.wapiti.test/")
        configuration.cookies = headless_cookies_to_cookiejar([{
            "name": "sid", "value": "s3cr3t", "domain": "browser.wapiti.test", "path": "/",
            "secure": True, "httpOnly": True,
        }])
        return configuration.cookies

    with patch("wapitiCore.main.getcookie.authenticate_in_browser", side_effect=fake_login) as login_mock:
        await getcookie_main(["-u", "https://browser.wapiti.test/", "-c", str(cookie_file), *option])

    login_mock.assert_called_once()
    data = json.loads(cookie_file.read_text(encoding="utf-8"))
    assert data[".browser.wapiti.test"]["/"]["sid"]["value"] == "s3cr3t"


@pytest.mark.asyncio
async def test_getcookie_browser_login_failure(tmp_path, caplog):
    cookie_file = tmp_path / "cookies.json"
    with patch("wapitiCore.main.getcookie.authenticate_in_browser", return_value=None):
        with pytest.raises(SystemExit) as exc_info:
            await getcookie_main(["-u", "https://browser.wapiti.test/", "-c", str(cookie_file), "--browser-login"])

    assert exc_info.value.code == 1
    assert "login in the browser failed" in caplog.text
    assert not cookie_file.exists()


@pytest.mark.asyncio
async def test_getcookie_browser_login_invalid_url(tmp_path):
    with patch("wapitiCore.main.getcookie.authenticate_in_browser") as login_mock:
        with pytest.raises(SystemExit) as exc_info:
            await getcookie_main([
                "-u", "https://browser.wapiti.test/", "-c", str(tmp_path / "cookies.json"),
                "--browser-login", "sso.wapiti.test",
            ])

    assert exc_info.value.code == 2
    login_mock.assert_not_called()


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_escapes_what_the_page_chose(tmp_path, capsys):
    """Field names, default values, the form action and logout links are printed with their control characters
    escaped: they come from the page and must not reach the terminal as escape sequences."""
    title = "\x1b]0;pwn\x07"
    page = (
        f"<form action='/login?a={title}' method='post'>"
        f"<input name='user{title}' value='def{title}'><input type='password' name='pass'>"
        "</form>"
    )
    url = "https://forms.wapiti.test/"
    respx.get(url).mock(return_value=httpx.Response(200, content=page.encode()))
    respx.route(host="forms.wapiti.test").mock(
        return_value=httpx.Response(200, content=f"<a href='/logout?x={title}'>Logout</a>".encode())
    )
    with patch("builtins.input", side_effect=["0", "bob"]) as mocked_input, \
            patch("wapitiCore.main.getcookie.getpass", return_value="x"):
        await getcookie_main(["-u", url, "-c", str(tmp_path / "cookies.json")])

    prompts = "".join(str(call.args[0]) for call in mocked_input.call_args_list if call.args)
    output = capsys.readouterr().out
    assert "\x1b" not in prompts and "\x07" not in prompts
    assert "\x1b" not in output and "\x07" not in output
    assert "\\x1b]0;pwn\\x07" in prompts
    assert "\\x1b]0;pwn\\x07" in output


def test_getcookie_url_credentials_cookie_saved_loaded_and_sent(tmp_path):
    """Credentials in the URL become the HTTP credentials, not part of the cookie host.

    The cookie saved by wapiti-getcookie must be found again by wapiti and sent in the
    Cookie header, and the password must not end up in the cookie file.
    """
    cookie_file = tmp_path / "cookies.json"
    args = build_parser().parse_args(
        ["-u", "http://user:pw@www.example.com:8080/", "-c", str(cookie_file)]
    )
    configuration = args_to_crawlerconfiguration(args)

    assert args.url == "http://www.example.com:8080/"
    assert configuration.base_request.url == "http://www.example.com:8080/"
    assert configuration.http_credential.username == "user"
    assert configuration.http_credential.password == "pw"

    cookie_jar = CookieJar()
    cookie_jar.set_cookie(Cookie(
        version=0, name="sid", value="abc", port=None, port_specified=False,
        domain="www.example.com", domain_specified=True, domain_initial_dot=False,
        path="/", path_specified=True, secure=False, expires=None, discard=True,
        comment=None, comment_url=None, rest={}, rfc2109=False,
    ))
    save_cookies(str(cookie_file), urlparse(args.url).netloc, cookie_jar)

    assert "pw" not in cookie_file.read_text(encoding="utf-8")
    json_cookie = JsonCookie()
    json_cookie.load(str(cookie_file))
    assert list(json_cookie.cookiedict) == [".www.example.com"]

    request = urllib.request.Request(args.url)
    json_cookie.cookiejar(urlparse(args.url).netloc).add_cookie_header(request)
    assert request.get_header("Cookie") == "sid=abc"


def test_getcookie_explicit_auth_user_wins_over_url_credentials(tmp_path):
    args = build_parser().parse_args([
        "-u", "http://user:pw@www.example.com/", "-c", str(tmp_path / "cookies.json"),
        "--auth-user", "alice", "--auth-password", "secret",
    ])
    configuration = args_to_crawlerconfiguration(args)

    assert args.url == "http://www.example.com/"
    assert configuration.http_credential.username == "alice"
    assert configuration.http_credential.password == "secret"


def test_headers_from_args():
    args = build_parser().parse_args(
        ["-u", "http://perdu.com/", "-c", "cookies.json", "-H", "X-Name: caf\u00e9: 1", "-H", "ignored", "-A", "\u00e9"]
    )
    configuration = args_to_crawlerconfiguration(args)
    assert configuration.headers == {"X-Name": "caf\u00e9: 1"}
    assert configuration.user_agent == "\u00e9"


def test_non_ascii_header_name_is_refused():
    args = build_parser().parse_args(["-u", "http://perdu.com/", "-c", "cookies.json", "-H", "\u00e9: 1"])
    with pytest.raises(InvalidOptionValue, match="-H"):
        args_to_crawlerconfiguration(args)


@pytest.mark.parametrize(
    "fields, answers, sent",
    [
        # One question for each visible field
        ('<input name="code[]"><input name="code[]">', ["1", "2"], [["code[]", "1"], ["code[]", "2"]]),
        # The hidden field doubling a checkbox does not hide it
        (REMEMBER_ME, [""], [["remember", "0"], ["remember", "1"]]),
        (REMEMBER_ME, ["n"], [["remember", "0"]]),
        (REMEMBER_ME, ["N "], [["remember", "0"]]),
        (REMEMBER_ME, ["yes"], [["remember", "0"], ["remember", "yes"]]),
        # "n" is only special for a checkbox
        ('<input name="user">', ["n"], [["user", "n"]]),
        # Two hidden fields keep their own value, without any question
        (
            '<input type="hidden" name="id[]" value="1"><input type="hidden" name="id[]" value="2">',
            [], [["id[]", "1"], ["id[]", "2"]],
        ),
        # A single button is pressed
        (
            '<input type="submit" name="go" value="Login"><input type="submit" name="go" value="Cancel">',
            [], [["go", "Login"]],
        ),
        ('<button name="go" value="Login"></button><button name="go" value="Cancel"></button>', [""], [["go", "Login"]]),
    ],
)
@respx.mock
@pytest.mark.asyncio
async def test_interactive_login_with_fields_sharing_a_name(fields, answers, sent):
    route = respx.post("http://perdu.com/login").mock(return_value=httpx.Response(200))
    page = f'<form method="POST" action="/login">{fields}</form>'
    with patch("builtins.input", side_effect=["0", *answers]) as mock_input:
        await interactive_login(CrawlerConfiguration(Request("http://perdu.com/")), page, "http://perdu.com/")

    assert mock_input.call_count == 1 + len(answers)
    assert [list(pair) for pair in parse_qsl(route.calls.last.request.content.decode())] == sent


def test_getcookie_does_not_load_the_attack_code():
    """The command only logs in: loading the attack modules and their database makes it slower to start."""
    code = "import sys, wapitiCore.main.getcookie; print([m for m in ('wapitiCore.attack', 'sqlalchemy') if m in sys.modules])"
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert result.stdout.strip() == "[]"


@pytest.mark.asyncio
@respx.mock
async def test_getcookie_invalid_cookie_path_sends_nothing(tmp_path, caplog):
    """An unusable -c/--cookie path stops wapiti-getcookie before any request is sent."""
    existing_file = tmp_path / "existing_file"
    existing_file.write_text("x", encoding="utf-8")
    respx.route().mock(return_value=httpx.Response(200))

    invalid_paths = [
        str(tmp_path / "missing_dir" / "cookies.json"),
        str(tmp_path),
        f"{tmp_path / 'cookies.json'}{os.sep}",
        str(existing_file / "cookies.json"),
        "",
        "bad\x00cookies.json",
    ]

    for cookie_path in invalid_paths:
        caplog.clear()
        with pytest.raises(SystemExit) as exc_info:
            await getcookie_main(["-u", "https://direct.wapiti.test/", "-c", cookie_path])

        assert exc_info.value.code == 2
        assert "Invalid argument for option -c/--cookie" in caplog.text
        assert respx.calls.call_count == 0


@pytest.mark.asyncio
@respx.mock
@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="POSIX non-root permission test")
async def test_getcookie_unwritable_cookie_path_sends_nothing(tmp_path, caplog):
    """A read-only cookie file or parent directory stops wapiti-getcookie before any request is sent."""
    ro_dir = tmp_path / "readonly_dir"
    ro_dir.mkdir()
    ro_file = tmp_path / "readonly.json"
    ro_file.write_text("{}", encoding="utf-8")
    ro_dir.chmod(0o555)
    ro_file.chmod(0o444)
    respx.route().mock(return_value=httpx.Response(200))

    try:
        for cookie_path in (str(ro_dir / "cookies.json"), str(ro_file)):
            caplog.clear()
            with pytest.raises(SystemExit) as exc_info:
                await getcookie_main(["-u", "https://direct.wapiti.test/", "-c", cookie_path])

            assert exc_info.value.code == 2
            assert "Invalid argument for option -c/--cookie" in caplog.text
            assert respx.calls.call_count == 0
    finally:
        ro_dir.chmod(0o755)
        ro_file.chmod(0o644)
@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://127.0.0.1/",
        "http://127.0.0.1:99999/",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:abc/",
        "http://:8080/",
        "http://[invalid/",
        "http://[::1]a/",
    ],
)
async def test_getcookie_invalid_urls_exit_cleanly(bad_url, tmp_path, caplog):
    """Malformed or non-HTTP(S) -u URLs stop wapiti-getcookie with exit code 2 before sending requests."""
    cookie_file = tmp_path / "cookies.json"
    respx.route().mock(return_value=httpx.Response(200))

    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", bad_url, "-c", str(cookie_file)])

    assert exc_info.value.code == 2
    assert "Invalid base URL" in caplog.text
    assert respx.calls.call_count == 0
    assert not cookie_file.exists()


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf"])
async def test_getcookie_invalid_timeout_exits_cleanly(timeout, tmp_path, caplog):
    """Non-positive or non-finite -t/--timeout stops wapiti-getcookie with exit code 2 before sending requests."""
    cookie_file = tmp_path / "cookies.json"
    respx.route().mock(return_value=httpx.Response(200))

    with pytest.raises(SystemExit) as exc_info:
        await getcookie_main(["-u", "https://direct.wapiti.test/", "-c", str(cookie_file), "-t", timeout])

    assert exc_info.value.code == 2
    assert "Invalid argument for option -t/--timeout" in caplog.text
    assert respx.calls.call_count == 0
    assert not cookie_file.exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_login_url", ["ftp://sso.wapiti.test/", "http://127.0.0.1:99999/", "http://[invalid/"])
async def test_getcookie_browser_login_rejects_malformed_urls(bad_login_url, tmp_path):
    with patch("wapitiCore.main.getcookie.authenticate_in_browser") as login_mock:
        with pytest.raises(SystemExit) as exc_info:
            await getcookie_main([
                "-u", "https://browser.wapiti.test/", "-c", str(tmp_path / "cookies.json"),
                "--browser-login", bad_login_url,
            ])

    assert exc_info.value.code == 2
    login_mock.assert_not_called()
