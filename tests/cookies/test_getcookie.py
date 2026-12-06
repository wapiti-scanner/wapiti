from tempfile import NamedTemporaryFile
import json
from unittest.mock import patch

import pytest
import respx
import httpx

from wapitiCore.main.getcookie import getcookie_main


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
@patch("builtins.input", side_effect=["0", "bob", "letmein"])  # Mock calls to input()
async def test_getcookie_fill_one_form(_):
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
        ["-a", "john"],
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
