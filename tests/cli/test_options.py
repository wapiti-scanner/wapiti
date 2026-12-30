import os
import sys
from argparse import Namespace
from pathlib import Path
from time import monotonic
from unittest import mock

import respx
from httpcore import URL
import httpx
import pytest

from wapitiCore.attack.modules.core import all_modules
from wapitiCore.net import Request, Response
from wapitiCore.main.wapiti import validate_basic_args, wapiti_main
from wapitiCore.controller.wapiti import Wapiti, InvalidOptionValue

# Mock persister/callback signatures impose arguments unused by the test bodies, and tests
# deliberately reach into client internals (_client, _mounts, _pool...) to assert proxy wiring.
# pylint: disable=unused-argument,protected-access


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.write_report")
async def test_max_attack_time(_):

    max_attack_time = 10
    delta = 0.1 # max-attack-time percentage

    class CustomMock:
        CONFIG_DIR = ""

        def __init__(self):
            pass

        async def count_paths(self):
            return 0

        async def count_attacked(self, _name):
            return 0

        async def set_attacked(self, path_ids, module_name):
            return

        async def add_payload(self, request_id, payload_type, module,  # pylint: disable=too-many-positional-arguments
            category = None, level = 0, request = None, parameter = "",
            info = "", wstg = None, response = None):
            return

        async def get_links(self, attack_module):
            request = Request("http://perdu.com/test/config/")
            request.path_id = 0
            response = Response(
                httpx.Response(
                    status_code=200,
                    headers={"content-type": "text/html"},
                ),
                url="http://perdu.com/test/config/"
            )
            yield request, response

        async def get_forms(self, attack_module):
            request = Request("http://perdu.com/test/config/", "POST")
            request.path_id = 0
            response = Response(
                httpx.Response(
                    status_code=200,
                    headers={"content-type": "text/html"},
                ),
                url="http://perdu.com/test/config/"
            )
            yield request, response

        async def get_root_url(self):
            return "http://perdu.com/"

    with mock.patch("os.makedirs", return_value=True):
        cli = Wapiti(Request("http://perdu.com/"), session_dir="/dev/shm")
        cli.persister = CustomMock()
        cli._active_scanner.persister = CustomMock()
        cli.active_scanner.set_max_attack_time(max_attack_time)
        cli.active_scanner.set_attack_options({"timeout": 10, "tasks": 1})

        cli.active_scanner.set_modules("all")
        time = monotonic()
        await cli.active_scanner.attack()
        # execution time for all modules + delta of uncertainty
        max_run_duration = max_attack_time * (len(all_modules) + delta)
        assert monotonic() - time < max_run_duration


@pytest.mark.asyncio
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.update")
async def test_update_with_modules(mock_update):
    testargs = ["wapiti", "--update", "-m", "wapp,nikto"]
    with mock.patch.object(sys, 'argv', testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert not exc_info.value.code
    mock_update.assert_called_once_with("wapp,nikto")


@pytest.mark.asyncio
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.update")
async def test_update_with_not_valid_url(mock_update):
    testargs = ["wapiti", "--update", "-m", "wapp", "--wapp-url", "htp:/perdu"]
    with mock.patch.object(sys, 'argv', testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    mock_update.assert_not_called()


@pytest.mark.asyncio
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.update")
async def test_update_without_modules(mock_update):
    """Without a list of modules, all of them are updated."""
    testargs = ["wapiti", "--update"]
    with mock.patch.object(sys, 'argv', testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert not exc_info.value.code
    mock_update.assert_called_once_with(None)

@pytest.mark.asyncio
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.update")
async def test_update_with_wapp_url(mock_update):
    testargs = [
        "wapiti", "--update", "-m", "wapp", "--wapp-url",
        "https://raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/main/"
    ]
    with mock.patch.object(sys, 'argv', testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert not exc_info.value.code
    mock_update.assert_called_once_with("wapp")

@pytest.mark.asyncio
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.update")
async def test_update_with_wapp_dir(mock_update):
    testargs = ["wapiti", "--update", "-m", "wapp", "--wapp-dir", "/"]
    with mock.patch.object(sys, 'argv', testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert not exc_info.value.code
    mock_update.assert_called_once_with("wapp")


@pytest.mark.asyncio
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.update", return_value=False)
async def test_failed_update_exit_status(_):
    with mock.patch.object(sys, "argv", ["wapiti", "--update"]):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 1


@pytest.mark.asyncio
async def test_update_with_proxy():
    """Let's ensure that the proxy is used when updating modules resources."""
    testargs = ["wapiti", "--update", "--proxy", "http://127.0.0.42:1234", "-m", "nikto"]

    with mock.patch.object(sys, 'argv', testargs):
        with mock.patch("wapitiCore.attack.mod_nikto.ModuleNikto") as mock_nikto:
            mock_nikto.return_value.update = mock.AsyncMock()
            with pytest.raises(SystemExit):
                await wapiti_main()

            # Check that Nikto is initialized with a Crawler that is configured with a proxy
            async_crawler = mock_nikto.call_args[0][0]
            httpx_client = async_crawler._client
            for httpx_transport in httpx_client._mounts.values():
                proxy_url = httpx_transport._pool._proxy_url
                assert proxy_url == URL(scheme="http", host="127.0.0.42", port=1234, target="/")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "proxy, expected",
    [
        ("http://127.0.0.42:3128", URL(scheme="http", host="127.0.0.42", port=3128, target="/")),
        ("https://proxy.example.com/", URL(scheme="https", host="proxy.example.com", port=None, target="/")),
        ("http://user:pass@127.0.0.42:3128", URL(scheme="http", host="127.0.0.42", port=3128, target="/")),
        ("http://[::1]:8080", URL(scheme="http", host="::1", port=8080, target="/")),
        ("socks://127.0.0.42:1080", URL(scheme="socks5", host="127.0.0.42", port=1080, target="/")),
        ("socks5://127.0.0.42:9050", URL(scheme="socks5", host="127.0.0.42", port=9050, target="/")),
        ("socks5h://127.0.0.42:9050", URL(scheme="socks5", host="127.0.0.42", port=9050, target="/")),
    ],
)
async def test_valid_proxy_is_used(proxy, expected):
    """-p/--proxy accepts http(s) and socks proxies, socks5h included, and the crawler goes through them."""
    testargs = ["wapiti", "--update", "-m", "nikto", "--proxy", proxy]

    with mock.patch.object(sys, "argv", testargs):
        with mock.patch("wapitiCore.attack.mod_nikto.ModuleNikto") as mock_nikto:
            mock_nikto.return_value.update = mock.AsyncMock()
            with pytest.raises(SystemExit):
                await wapiti_main()

            async_crawler = mock_nikto.call_args[0][0]
            httpx_client = async_crawler._client
            for httpx_transport in httpx_client._mounts.values():
                proxy_url = httpx_transport._pool._proxy_url
                assert proxy_url == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "proxy",
    [
        "127.0.0.42:3128",
        "ftp://127.0.0.42:3128",
        "http://127.0.0.42:99999",
        "http://127.0.0.42:0",
        "http://127.0.0.42:abc",
        "http://",
        "http://:3128",
        "http://exa mple.com:3128",
        "",
    ],
)
async def test_invalid_proxy_exits_cleanly(proxy, caplog):
    """An unusable -p/--proxy must exit with a clean message and code 2 instead of being skipped or crashing."""
    testargs = ["wapiti", "-u", "http://perdu.com/", "--proxy", proxy]

    with mock.patch.object(sys, "argv", testargs), mock.patch("wapitiCore.main.wapiti.Wapiti") as mock_wapiti:
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "Invalid argument for option -p/--proxy" in caplog.text
    mock_wapiti.assert_not_called()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.main.wapiti.check_http_auth", return_value=True)
async def test_use_http_creds(mock_check_http_auth, _ ):
    """Let's ensure that the proxy is used when updating modules resources."""
    testargs = [
        "wapiti", "--auth-user", "test", "--auth-password", "test",
        "--url", "http://testphp.vulnweb.com/", "-m", "", "--scope", "url"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_check_http_auth.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.main.wapiti.async_try_form_login", return_value=(False, {}, []))
async def test_use_web_creds(mock_async_try_form_login, _):
    """Let's ensure that the proxy is used when updating modules resources."""
    testargs = [
        "wapiti",
        "--form-user", "test",
        "--form-password", "test",
        "--form-url", "http://testphp.vulnweb.com/login.php",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "",
        "--scope", "url"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_async_try_form_login.assert_called_once()

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "option, login_url",
    [
        (["--browser-login"], "http://testphp.vulnweb.com/"),
        (["--browser-login", "https://sso.vulnweb.com/login"], "https://sso.vulnweb.com/login"),
    ],
)
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
async def test_browser_login(_, tmp_path, option, login_url):
    """The browser opens on the target URL when --browser-login is given without a URL."""
    testargs = [
        "wapiti", "--url", "http://testphp.vulnweb.com/", "-m", "", "--scope", "url",
        "--store-session", str(tmp_path), *option,
    ]

    with mock.patch.object(sys, "argv", testargs), \
            mock.patch("wapitiCore.main.wapiti.authenticate_in_browser") as mock_login:
        await wapiti_main()

    assert mock_login.call_args.args[1:] == (login_url, "http://testphp.vulnweb.com/")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "option, login_name",
    [
        (["--browser-login"], "authenticate_in_browser"),
        (["--side-file", "login.side"], "authenticate_with_side_file"),
    ],
)
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
async def test_browser_login_gets_url_credentials(_, tmp_path, option, login_name):
    """--side-file/--browser-login run after the HTTP credentials are set:
    the configuration they receive must hold the ones from the base URL."""
    testargs = [
        "wapiti", "--url", "http://user:secret@testphp.vulnweb.com/", "-m", "", "--scope", "url",
        "--store-session", str(tmp_path), *option,
    ]

    with mock.patch.object(sys, "argv", testargs), \
            mock.patch("wapitiCore.main.wapiti.check_http_auth", return_value=True), \
            mock.patch(f"wapitiCore.main.wapiti.{login_name}") as mock_login:
        await wapiti_main()

    configuration = mock_login.call_args.args[0]
    assert configuration.http_credential is not None
    assert configuration.http_credential.username == "user"
    assert configuration.http_credential.password == "secret"
    assert configuration.browser_http_credentials() == {
        "username": "user",
        "password": "secret",
        "origin": "http://testphp.vulnweb.com",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("login_result, exit_code", [(None, 1), ("unused", 2)])
async def test_browser_login_errors(tmp_path, login_result, exit_code):
    """A failed login stops the scan, so does an invalid URL (before any browser is opened)."""
    login_url = "https://sso.vulnweb.com/" if login_result is None else "sso.vulnweb.com"
    testargs = [
        "wapiti", "--url", "http://testphp.vulnweb.com/", "-m", "", "--scope", "url",
        "--store-session", str(tmp_path), "--browser-login", login_url,
    ]

    with mock.patch.object(sys, "argv", testargs), \
            mock.patch("wapitiCore.main.wapiti.authenticate_in_browser", return_value=login_result) as mock_login:
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == exit_code
    assert mock_login.called is (login_result is None)


# Test swagger option with a valid url
@respx.mock
@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse", name="mock_browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack", name="mock_attack")
async def test_swagger_valid_url(mock_attack, mock_browse):
    swagger_url = "https://petstore.swagger.io/v2/swagger.json"

    swagger_path = Path(__file__).parent.parent / "parsers" / "data" / "swagger.json"
    with swagger_path.open(encoding="utf-8") as file_obj:
        respx.get(swagger_url).mock(
            return_value=httpx.Response(
                200,
                text=file_obj.read()
            )
        )

    testargs = [
        "wapiti",
        "-u", "https://petstore.swagger.io",
        "--swagger", swagger_url,
        "-m", ""
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_browse.assert_called_once()
        mock_attack.assert_called_once()

# Test swagger option with an invalid url or when option break
@respx.mock
@pytest.mark.asyncio
async def test_swagger_invalid_url():
    swagger_url = "http://testphp.vulnweb.com/swagger.json"
    respx.get(swagger_url).mock(
        return_value=httpx.Response(
            404,
            text="Not found"
        )
    )

    testargs = [
        "wapiti",
        "-u", "http://testphp.vulnweb.com",
        "--swagger", swagger_url,
        "-m", ""
    ]

    with mock.patch.object(sys, "argv", testargs):
        # A clean error message, not a traceback
        with pytest.raises(SystemExit) as exit_info:
            await wapiti_main()
        assert exit_info.value.code == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args",
    [
        ["--endpoint", "not a url"],
        ["--external-endpoint", "not a url"],
        ["--internal-endpoint", "not a url"],
        ["-m", "cms", "--cms", "bogus"],
        ["-m", "wapp", "--wapp-url", "not a url"],
        ["-m", "wapp", "--wapp-dir", "/nope"],
    ],
)
async def test_invalid_attack_options_exit_cleanly(extra_args, caplog):
    """Invalid --endpoint/--cms/--wapp-* values must exit with a clean message, not a traceback."""
    testargs = ["wapiti", "-u", "http://perdu.com/", *extra_args]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "Invalid argument for option" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args",
    [
        ["--form-user", "bob", "--form-password", "s3cr3t"],
        ["--form-data", "user=bob"],
        ["--form-user", "bob", "--form-url", "http://perdu.com/login"],
    ],
)
async def test_invalid_form_options_exit_cleanly(extra_args, caplog):
    """A missing --form-url or an incomplete form credential must exit with a clean message, not a traceback."""
    testargs = ["wapiti", "-u", "http://perdu.com/", *extra_args]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "Invalid argument for option" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args",
    [
        ["-a", "bob%s3cr3t"],
        ["--auth-cred", "bob%s3cr3t"],
        ["--form-cred", "bob%s3cr3t"],
        ["--max-links-per-page", "10"],
    ],
)
async def test_removed_options_are_rejected(extra_args, capsys):
    """Options removed from Wapiti must be refused instead of being silently ignored."""
    testargs = ["wapiti", "-u", "http://perdu.com/", *extra_args]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err


@pytest.mark.asyncio
@pytest.mark.parametrize("port", ["0", "65536", "70000", "-1"])
async def test_out_of_range_mitm_port_exits_cleanly(port, caplog):
    """--mitm-port outside 1-65535 must exit with a clean message, not a ValueError traceback."""
    testargs = ["wapiti", "-u", "http://perdu.com/", "--mitm-port", port]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "Invalid argument for option --mitm-port" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args, expected_option",
    [
        (["-t", "0"], "-t/--timeout"),
        (["-t", "-1"], "-t/--timeout"),
        (["-t", "nan"], "-t/--timeout"),
        (["--max-scan-time", "0"], "--max-scan-time"),
        (["--max-scan-time", "-1"], "--max-scan-time"),
        (["--max-scan-time", "nan"], "--max-scan-time"),
        (["--max-attack-time", "0"], "--max-attack-time"),
        (["--max-attack-time", "-1"], "--max-attack-time"),
        (["--max-attack-time", "nan"], "--max-attack-time"),
        (["-d", "-1"], "-d/--depth"),
        (["--max-files-per-dir", "-1"], "--max-files-per-dir"),
        (["--max-parameters", "-1"], "--max-parameters"),
        (["--max-same-name", "-1"], "--max-same-name"),
        (["--wait", "-1"], "--wait"),
        (["--wait", "nan"], "--wait"),
        (["--wait", "inf"], "--wait"),
        (["-t", "inf"], "-t/--timeout"),
        (["--max-scan-time", "inf"], "--max-scan-time"),
        (["--max-attack-time", "inf"], "--max-attack-time"),
    ],
)
async def test_invalid_numeric_options_exit_cleanly(extra_args, expected_option, caplog):
    """Invalid numeric limits and timeouts must exit with a clean message and code 2."""
    testargs = ["wapiti", "-u", "http://perdu.com/", *extra_args]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert f"Invalid argument for option {expected_option}" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra_args",
    [
        ["-d", "0"],
        ["--max-files-per-dir", "0"],
        ["--max-parameters", "0"],
        ["--max-same-name", "0"],
        ["-t", "0.5"],
        ["--max-scan-time", "0.5"],
        ["--max-attack-time", "0.5"],
        ["--wait", "0"],
        ["--wait", "0.5"],
    ],
)
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack", return_value=False)
async def test_valid_numeric_boundary_options_accepted(_, __, tmp_path, extra_args):
    """Zero defaults (-d 0, --max-files-per-dir 0, --max-parameters 0, --max-same-name 0) and positive floats remain valid."""
    testargs = [
        "wapiti", "-u", "http://perdu.com/", "-m", "",
        "--store-session", str(tmp_path), *extra_args,
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.controller.wapiti.Wapiti.add_start_url")
async def test_out_of_scope_swagger(mock_add_start_url, _, __):
    """Test with out-of-scope swagger"""
    test_file = Path(__file__).parent.parent / "parsers" / "data" / "openapi3.yaml"
    testsagrs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "--swagger", str(test_file),
        "-m", ""
    ]

    with mock.patch.object(sys, "argv", testsagrs):
        await wapiti_main()
        mock_add_start_url.assert_not_called()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.validate_cms_choices",return_value=(False, {}, []))
async def test_validate_cms_choices(mock_validate_cms_choices, _, __):
    """Let's ensure that the cms validator is called when the --cms is used."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "cms",
        "--cms", "drupal,joomla,prestashop,spip,wp",
        "--scope", "url"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_validate_cms_choices.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.is_mod_cms_set",return_value=(False, {}, []))
async def test_is_mod_cms_set(mock_is_mod_cms_set, _, __):
    """Let's ensure that the --cms option is only used when the module cms is called."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "cms",
        "--cms", "drupal"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_is_mod_cms_set.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.is_mod_wapp_or_update_set",return_value=(False, {}, []))
async def test_mod_wapp_is_set(mock_is_mod_wapp_or_update_set, _, __):
    """Let's ensure that the --wapp-url option is only used when the module wapp or update option is called."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "wapp",
        "--wapp-url", "https://raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/main/"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_is_mod_wapp_or_update_set.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.is_mod_wapp_or_update_set",return_value=(False, {}, []))
async def test_mod_wapp_is_not_set(mock_is_mod_wapp_or_update_set, _, __):
    """Let's ensure that the --wapp-url option is only used when the module wapp or update option is called."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "xss",
        "--wapp-url", "https://raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/main/"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_is_mod_wapp_or_update_set.assert_called_once()

@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.is_mod_wapp_or_update_set",return_value=(False, {}, []))
async def test_mod_wapp_is_set_with_wapp_dir(mock_is_mod_wapp_or_update_set, _, __):
    """Let's ensure that the --wapp-dir option is only used when the module wapp or update option is called."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "wapp",
        "--wapp-dir", "/"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_is_mod_wapp_or_update_set.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.is_mod_wapp_or_update_set",return_value=(False, {}, []))
async def test_mod_wapp_is_not_set_with_wapp_dir(mock_is_mod_wapp_or_update_set, _, __):
    """Let's ensure that the --wapp-dir option is only used when the module wapp or update option is called."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "xss",
        "--wapp-dir", "/"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_is_mod_wapp_or_update_set.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.is_valid_url", return_value=(False, {}, []))
async def test_is_valid_url(mock_is_valid_url, _, __):
    """Let's ensure that the --wapp-url option is only used when the module wapp or update option is called."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "wapp",
        "--wapp-url", "https://raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/main/"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_is_valid_url.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
@mock.patch("wapitiCore.main.wapiti.is_valid_url", return_value=(False, {}, []))
async def test_is_not_valid_url(mock_is_valid_url, _, __):
    """Let's ensure that the --wapp-url option is only used when the module wapp or update option is called."""
    testargs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/",
        "-m", "wapp",
        "--wapp-url", "http::raw.githubusercontent.com/wapiti-scanner/wappalyzerfork/main/"
    ]

    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()
        mock_is_valid_url.assert_called_once()


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack")
async def test_basic_usage(_, __):
    """Test without option"""
    testsagrs = [
        "wapiti",
        "--url", "http://testphp.vulnweb.com/"
    ]

    with mock.patch.object(sys, "argv", testsagrs):
        await wapiti_main()


@pytest.mark.parametrize(
    "base_url",
    [
        "not-a-url",
        "example.com",
        "",
        "ftp://127.0.0.1/",
        "http://127.0.0.1:99999/",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:abc/",
        "http://:8080/",
        "http://[invalid/",
        "http://[::1]a/",
    ],
)
def test_invalid_base_url_exits_nonzero(base_url):
    """An invalid base URL must not exit with a success status code."""
    args = Namespace(base_url=base_url, tasks=2)
    with pytest.raises(SystemExit) as exit_info:
        validate_basic_args(args)
    assert exit_info.value.code not in (None, 0)


def test_valid_base_url_ok():
    args = Namespace(base_url="http://example.com/", tasks=2)
    assert validate_basic_args(args) == "http://example.com/"


def test_validate_basic_args_url_credentials():
    """Credentials in the base URL become the HTTP credentials, the URL keeps only the host."""
    args = Namespace(base_url="http://user:secret@example.com:8080/", tasks=2)
    assert validate_basic_args(args) == "http://example.com:8080/"
    assert args.http_user == "user"
    assert args.http_password == "secret"
    assert args.http_credentials_from_url is True


def test_validate_basic_args_explicit_credentials_win():
    """--auth-user/--auth-password win over the credentials in the base URL."""
    args = Namespace(
        base_url="http://user:secret@example.com/", tasks=2,
        http_user="explicit", http_password="explicit-secret",
    )
    assert validate_basic_args(args) == "http://example.com/"
    assert args.http_user == "explicit"
    assert args.http_password == "explicit-secret"
    assert not getattr(args, "http_credentials_from_url", False)


def test_validate_basic_args_empty_user_sets_no_credentials():
    """http://@host/ is stripped but must not send an empty Basic credential."""
    args = Namespace(base_url="http://@example.com/", tasks=2)
    assert validate_basic_args(args) == "http://example.com/"
    assert "http_user" not in args
    assert "http_password" not in args


@pytest.mark.asyncio
async def test_invalid_output_file_paths_exit_cleanly(tmp_path, caplog):
    """Unusable -o/--output paths for file-based formats must exit with code 2 before starting the scan."""
    existing_file = tmp_path / "existing_file"
    existing_file.write_text("x", encoding="utf-8")
    broken_link = tmp_path / "broken.json"
    broken_link.symlink_to(tmp_path / "missing_dir" / "target.json")

    invalid_cases = [
        str(tmp_path / "missing_dir" / "report.json"),
        str(tmp_path),
        f"{tmp_path / 'report.json'}{os.sep}",
        str(existing_file / "report.json"),
        str(broken_link),
        "",
        "bad\x00name.json",
    ]

    for output_path in invalid_cases:
        caplog.clear()
        testargs = ["wapiti", "-u", "http://perdu.com/", "-f", "json", "-o", output_path]
        with mock.patch.object(sys, "argv", testargs), mock.patch("wapitiCore.main.wapiti.Wapiti") as mock_wapiti:
            with pytest.raises(SystemExit) as exc_info:
                await wapiti_main()

        assert exc_info.value.code == 2
        assert "Invalid argument for option -o/--output" in caplog.text
        mock_wapiti.assert_not_called()


@pytest.mark.asyncio
async def test_invalid_html_output_paths_exit_cleanly(tmp_path, caplog):
    """Unusable -o/--output paths for HTML reports must exit with code 2 before starting the scan."""
    existing_file = tmp_path / "report.html"
    existing_file.write_text("x", encoding="utf-8")

    invalid_cases = [
        str(existing_file),
        str(existing_file / "nested"),
        "",
        "bad\x00dir",
    ]

    for output_path in invalid_cases:
        caplog.clear()
        testargs = ["wapiti", "-u", "http://perdu.com/", "-f", "html", "-o", output_path]
        with mock.patch.object(sys, "argv", testargs), mock.patch("wapitiCore.main.wapiti.Wapiti") as mock_wapiti:
            with pytest.raises(SystemExit) as exc_info:
                await wapiti_main()

        assert exc_info.value.code == 2
        assert "Invalid argument for option -o/--output" in caplog.text
        mock_wapiti.assert_not_called()


@pytest.mark.asyncio
async def test_invalid_log_paths_exit_cleanly(tmp_path, caplog):
    """Unusable --log paths must exit with code 2 before starting the scan."""
    existing_file = tmp_path / "existing_file"
    existing_file.write_text("x", encoding="utf-8")

    invalid_cases = [
        str(tmp_path / "missing_dir" / "wapiti.log"),
        str(tmp_path),
        str(existing_file / "wapiti.log"),
        "",
        "bad\x00.log",
    ]

    for log_path in invalid_cases:
        caplog.clear()
        testargs = ["wapiti", "-u", "http://perdu.com/", "--log", log_path]
        with mock.patch.object(sys, "argv", testargs), mock.patch("wapitiCore.main.wapiti.Wapiti") as mock_wapiti:
            with pytest.raises(SystemExit) as exc_info:
                await wapiti_main()

        assert exc_info.value.code == 2
        assert "Invalid argument for option --log" in caplog.text
        mock_wapiti.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="POSIX non-root permission test")
async def test_unwritable_output_and_log_paths_exit_cleanly(tmp_path, caplog):
    """Read-only output/log targets or parent directories must exit with code 2 at startup."""
    ro_dir = tmp_path / "readonly_dir"
    ro_dir.mkdir()
    ro_file = tmp_path / "readonly.json"
    ro_file.write_text("{}", encoding="utf-8")
    ro_dir.chmod(0o555)
    ro_file.chmod(0o444)

    cases = [
        (["-f", "json", "-o", str(ro_dir / "report.json")], "-o/--output"),
        (["-f", "json", "-o", str(ro_file)], "-o/--output"),
        (["-f", "html", "-o", str(ro_dir)], "-o/--output"),
        (["-f", "html", "-o", str(ro_dir / "sub" / "html_report")], "-o/--output"),
        (["--log", str(ro_dir / "wapiti.log")], "--log"),
        (["--log", str(ro_file)], "--log"),
    ]

    try:
        for extra_args, expected_option in cases:
            caplog.clear()
            testargs = ["wapiti", "-u", "http://perdu.com/", *extra_args]
            with mock.patch.object(sys, "argv", testargs), mock.patch("wapitiCore.main.wapiti.Wapiti") as mock_wapiti:
                with pytest.raises(SystemExit) as exc_info:
                    await wapiti_main()

            assert exc_info.value.code == 2
            assert f"Invalid argument for option {expected_option}" in caplog.text
            mock_wapiti.assert_not_called()
    finally:
        ro_dir.chmod(0o755)
        ro_file.chmod(0o644)


@pytest.mark.asyncio
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack", return_value=False)
async def test_valid_output_and_log_paths_accepted(_, __, tmp_path):
    """Valid --log, file -o, existing HTML dir -o, and nested new HTML dir -o remain accepted."""
    valid_cases = [
        ["-f", "json", "-o", str(tmp_path / "report.json")],
        ["-f", "html", "-o", str(tmp_path / "existing_html")],
        ["-f", "html", "-o", str(tmp_path / "new_parent" / "nested_html")],
        ["--log", str(tmp_path / "scan.log")],
    ]
    (tmp_path / "existing_html").mkdir()

    from wapitiCore.main.log import logging as wapiti_logging, configure as configure_logging
    try:
        for extra_args in valid_cases:
            testargs = [
                "wapiti", "-u", "http://perdu.com/", "-m", "",
                "--store-session", str(tmp_path), *extra_args,
            ]
            with mock.patch.object(sys, "argv", testargs):
                await wapiti_main()
    finally:
        for handler in list(wapiti_logging.handlers):
            handler.close()
        configure_logging([{"sink": sys.stdout, "colorize": False, "level": "VERBOSE"}])
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "start_url",
    [
        "http://127.0.0.1:99999/",
        "http://127.0.0.1:0/",
        "http://:8080/",
        "http://[invalid/",
        "http://[::1]a/",
    ],
)
async def test_invalid_start_url_exits_cleanly(start_url, tmp_path, caplog):
    """Malformed -s/--start URLs must exit cleanly with code 2 instead of crashing in Request()."""
    testargs = ["wapiti", "-u", "http://perdu.com/", "-s", start_url, "--store-session", str(tmp_path)]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "Invalid argument for option -s" in caplog.text


@pytest.mark.asyncio
async def test_invalid_start_url_in_file_exits_cleanly(tmp_path, caplog):
    """Malformed URLs inside a -s file must also exit cleanly with code 2."""
    url_file = tmp_path / "urls.txt"
    url_file.write_text("http://perdu.com/ok\nhttp://127.0.0.1:99999/bad\n", encoding="utf-8")
    testargs = ["wapiti", "-u", "http://perdu.com/", "-s", str(url_file), "--store-session", str(tmp_path)]

    with mock.patch.object(sys, "argv", testargs):
        with pytest.raises(SystemExit) as exc_info:
            await wapiti_main()

    assert exc_info.value.code == 2
    assert "Invalid argument for option -s" in caplog.text


@pytest.mark.parametrize(
    "base_url",
    [
        "http://[::1]:8080/",
        "http://b\u00fccher.example/",
        "http://user:secret@example.com:8080/",
        "HTTP://example.com/",
        "http://example.com",
    ],
)
def test_valid_base_urls_accepted(base_url):
    """IPv6 with port, IDN, credentials, upper-case scheme, and pathless URLs remain accepted for -u."""
    from wapitiCore.net import Request
    args = Namespace(base_url=base_url, tasks=2)
    url = validate_basic_args(args)
    assert Request(url).url


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "start_url",
    [
        "http://[::1]:8080/",
        "http://b\u00fccher.example/",
        "http://user:secret@example.com:8080/",
        "HTTP://example.com/",
        "http://example.com",
    ],
)
@mock.patch("wapitiCore.main.wapiti.Wapiti.browse")
@mock.patch("wapitiCore.attack.active_scanner.ActiveScanner.attack", return_value=False)
@mock.patch("wapitiCore.controller.wapiti.Wapiti.add_start_url")
async def test_valid_start_urls_accepted(mock_add_start_url, _, __, tmp_path, start_url):
    """IPv6 with port, IDN, credentials, upper-case scheme, and pathless URLs remain accepted for -s."""
    testargs = [
        "wapiti", "-u", "http://perdu.com/", "-s", start_url, "-m", "",
        "--store-session", str(tmp_path),
    ]
    with mock.patch.object(sys, "argv", testargs):
        await wapiti_main()

    mock_add_start_url.assert_called_once()


def test_set_intercepting_proxy_port_rejects_zero_and_rechecks_on_set_proxy(tmp_path):
    """Wapiti.set_intercepting_proxy_port() rejects 0 directly and set_proxy() validates when a port is set."""
    from wapitiCore.controller.exceptions import InvalidOptionValue
    from wapitiCore.controller.wapiti import Wapiti
    from wapitiCore.net import Request

    wap = Wapiti(Request("http://perdu.com/"), session_dir=str(tmp_path))
    with pytest.raises(InvalidOptionValue, match="--mitm-port"):
        wap.set_intercepting_proxy_port(0)

    wap.set_intercepting_proxy_port(8080)
    wap.set_proxy("http://127.0.0.1:3128/")
    assert wap.crawler_configuration.proxy == "http://127.0.0.1:3128/"
