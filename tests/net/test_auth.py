import json
import sys
from unittest.mock import AsyncMock, MagicMock, PropertyMock, patch
from http.cookiejar import CookieJar

import pytest
import httpx
import respx
from playwright.async_api import Error as PlaywrightError

from wapitiCore.net.auth import (
    _create_login_request,
    async_try_form_login,
    _enter_pressed,
    authenticate_in_browser,
    authenticate_with_side_file,
    login_with_raw_data,
    load_form_script,
    check_http_auth
)
from wapitiCore.net.classes import CrawlerConfiguration, FormCredential, HttpCredential, RawCredential
from wapitiCore.net import Request
from wapitiCore.net.scope import Scope

# Sample HTML for a login page
LOGIN_PAGE_HTML = """
<html>
  <body>
    <form action="/login" method="post">
      <input type="text" name="username">
      <input type="password" name="password">
      <input type="submit" value="Login">
    </form>
  </body>
</html>
"""

# Sample HTML for a page after successful login
LOGGED_IN_HTML = """
<html>
  <body>
    <h1>Welcome!</h1>
    <a href="/logout">Logout</a>
  </body>
</html>
"""

# Sample HTML for a page after failed login
LOGIN_FAILED_HTML = """
<html>
  <body>
    <p>Invalid credentials</p>
    <form action="/login" method="post">
      <input type="text" name="username">
      <input type="password" name="password">
      <input type="submit" value="Login">
    </form>
  </body>
</html>
"""


@pytest.mark.asyncio
class TestAuth:
    """Unit tests for the auth module."""

    @pytest.fixture
    def crawler_configuration(self):
        """Returns a default CrawlerConfiguration."""
        base_request = Request("http://wapiti.test/")
        return CrawlerConfiguration(base_request)

    @respx.mock
    async def test_form_login_success_no_headless(self, crawler_configuration):
        """Test successful form-based login without headless mode."""
        login_url = "http://wapiti.test/login"
        form_creds = FormCredential(
            url=login_url,
            username="admin",
            password="password"
        )

        respx.get(login_url).mock(return_value=httpx.Response(200, text=LOGIN_PAGE_HTML))
        respx.post("http://wapiti.test/login").mock(
            return_value=httpx.Response(200, text=LOGGED_IN_HTML, headers={"Set-Cookie": "sessionid=123"})
        )

        is_logged_in, form, disconnect_urls = await async_try_form_login(
            crawler_configuration,
            form_creds,
            headless_mode="no"
        )

        assert is_logged_in is True
        assert form == {
            'login_field': 'username', 'password_field': 'password', 'submitted_to': 'http://wapiti.test/login'
        }
        assert any("/logout" in url for url in disconnect_urls)
        assert any(c.name == "sessionid" for c in crawler_configuration.cookies)

    @respx.mock
    async def test_form_login_failure_no_headless(self, crawler_configuration):
        """Test failed form-based login without headless mode."""
        login_url = "http://wapiti.test/login"
        form_creds = FormCredential(
            url=login_url,
            username="admin",
            password="wrongpassword"
        )

        respx.get(login_url).mock(return_value=httpx.Response(200, text=LOGIN_PAGE_HTML))
        respx.post("http://wapiti.test/login").mock(return_value=httpx.Response(200, text=LOGIN_FAILED_HTML))

        is_logged_in, form, disconnect_urls = await async_try_form_login(
            crawler_configuration,
            form_creds,
            headless_mode="no"
        )

        assert is_logged_in is False
        assert form == {
            'login_field': 'username', 'password_field': 'password', 'submitted_to': 'http://wapiti.test/login'
        }
        assert not disconnect_urls

    @respx.mock
    @patch("wapitiCore.net.auth.async_playwright")
    async def test_form_login_success_headless(self, mock_async_playwright, crawler_configuration):
        """Test successful form-based login with headless mode."""
        login_url = "http://wapiti.test/login"
        form_creds = FormCredential(
            url=login_url,
            username="admin",
            password="password"
        )

        mock_page = AsyncMock()
        mock_page.content.return_value = LOGIN_PAGE_HTML
        mock_page.url = login_url
        mock_context = AsyncMock()
        mock_context.new_page.return_value = mock_page
        mock_context.cookies.return_value = []
        mock_browser = AsyncMock()
        mock_browser.new_context.return_value = mock_context
        mock_playwright = AsyncMock()
        mock_playwright.firefox.launch.return_value = mock_browser
        mock_async_playwright.return_value.__aenter__.return_value = mock_playwright

        respx.post("http://wapiti.test/login").mock(
            return_value=httpx.Response(200, text=LOGGED_IN_HTML, headers={"Set-Cookie": "sessionid=123"})
        )

        is_logged_in, form, disconnect_urls = await async_try_form_login(
            crawler_configuration,
            form_creds,
            headless_mode="hidden"
        )

        assert is_logged_in is True
        assert form == {
            'login_field': 'username', 'password_field': 'password', 'submitted_to': 'http://wapiti.test/login'
        }
        assert any("/logout" in url for url in disconnect_urls)
        assert any(c.name == "sessionid" for c in crawler_configuration.cookies)

    @respx.mock
    async def test_login_with_raw_data(self, crawler_configuration):
        """Test login with raw data."""
        login_url = "http://wapiti.test/api/login"
        raw_creds = RawCredential(
            url=login_url,
            data='{"user": "admin", "pass": "secret"}',
            enctype="application/json"
        )

        respx.post(login_url).mock(
            return_value=httpx.Response(200, json={"status": "ok"}, headers={"Set-Cookie": "token=abc"})
        )

        await login_with_raw_data(crawler_configuration, raw_creds)

        assert any(c.name == "token" for c in crawler_configuration.cookies)
        sent_request = respx.calls.last.request
        assert sent_request.method == "POST"
        assert sent_request.content == b'{"user": "admin", "pass": "secret"}'
        assert sent_request.headers["content-type"] == "application/json"

    @patch("wapitiCore.net.auth.async_playwright")
    async def test_authenticate_with_side_file(self, mock_async_playwright, tmp_path, crawler_configuration):
        """Test authentication using a .side file."""
        side_content = {
            "url": "http://wapiti.test",
            "tests": [{
                "commands": [
                    {"command": "open", "target": "/login"},
                    {"command": "type", "target": "id=username", "value": "admin"},
                    {"command": "type", "target": "css=input[name=password]", "value": "password"},
                    {"command": "click", "target": "xpath=//input[@type='submit']"}
                ]
            }]
        }
        side_file = tmp_path / "login.side"
        side_file.write_text(json.dumps(side_content))

        mock_page = AsyncMock()
        mock_context = AsyncMock()
        mock_context.new_page.return_value = mock_page
        mock_context.cookies.return_value = [
            {
                "name": "sessionid",
                "value": "from-side-file",
                "domain": "wapiti.test",
                "path": "/",
                "secure": False,
                "httpOnly": False
            }
        ]
        mock_browser = AsyncMock()
        mock_browser.new_context.return_value = mock_context
        mock_playwright = AsyncMock()
        mock_playwright.firefox.launch.return_value = mock_browser
        mock_async_playwright.return_value.__aenter__.return_value = mock_playwright

        cookies = await authenticate_with_side_file(crawler_configuration, str(side_file), "hidden")

        assert any(c.name == "sessionid" for c in cookies)
        # We can't easily access a cookie by name from a CookieJar, so we iterate
        for cookie in cookies:
            if cookie.name == "sessionid":
                assert cookie.value == "from-side-file"
                break
        else:
            pytest.fail("Cookie not found")

        mock_page.goto.assert_called_once_with("http://wapiti.test/login")
        mock_page.fill.assert_any_call("#username", "admin")
        mock_page.fill.assert_any_call("input[name=password]", "password")
        mock_page.click.assert_called_once_with("//input[@type='submit']")

    async def test_load_form_script(self, tmp_path, crawler_configuration):
        """Test loading an external authentication script."""
        script_content = """
import asyncio

async def run(crawler_configuration, form_credential, headless):
    # This is a dummy script that just sets a cookie
    from http.cookiejar import Cookie
    from time import time
    cookie = Cookie(
        version=0, name='auth_script_cookie', value='success',
        port=None, port_specified=False,
        domain='wapiti.test', domain_specified=True, domain_initial_dot=False,
        path='/', path_specified=True,
        secure=False, expires=int(time()) + 3600,
        discard=True, comment=None, comment_url=None, rest={}
    )
    crawler_configuration.cookies.set_cookie(cookie)
"""
        script_file = tmp_path / "auth_script.py"
        script_file.write_text(script_content)

        crawler_configuration.cookies = CookieJar()
        await load_form_script(str(script_file), crawler_configuration)

        assert any(c.name == "auth_script_cookie" for c in crawler_configuration.cookies)
        for cookie in crawler_configuration.cookies:
            if cookie.name == "auth_script_cookie":
                assert cookie.value == "success"
                break
        else:
            pytest.fail("Cookie not found")

    @respx.mock
    async def test_async_login_raw_credentials_urlencoded(self, crawler_configuration):
        target_url = "http://perdu.com/userinfo.php"
        raw_credential = RawCredential(
            "uname=besthacker&pass=letmein",
            target_url
        )
        respx.post(target_url, data={"uname": "besthacker", "pass": "letmein"}).mock(
            return_value=httpx.Response(
                200,
                text="<p>Success</p>",
                headers={"Set-Cookie": "login=besthacker;"}
            )
        )

        await login_with_raw_data(crawler_configuration, raw_credential)
        assert any(c.name == "login" and c.value == "besthacker" for c in crawler_configuration.cookies)

    @respx.mock
    async def test_check_http_auth_success(self, crawler_configuration):
        respx.get(crawler_configuration.base_request.url).mock(return_value=httpx.Response(200))
        assert await check_http_auth(crawler_configuration) is True

    @respx.mock
    async def test_check_http_auth_failure(self, crawler_configuration):
        respx.get(crawler_configuration.base_request.url).mock(return_value=httpx.Response(401))
        assert await check_http_auth(crawler_configuration) is False

    @respx.mock
    @pytest.mark.parametrize("status,expected", [(401, False), (403, True), (404, True)])
    async def test_check_http_auth_url_credentials_only_abort_on_401(self, status, expected):
        """Credentials from the base URL itself: only a 401 aborts the scan."""
        configuration = CrawlerConfiguration(
            Request("http://example.com/"),
            http_credential=HttpCredential("user", "secret", from_url=True),
        )
        respx.get(configuration.base_request.url).mock(return_value=httpx.Response(status))
        assert await check_http_auth(configuration) is expected


def test_browser_http_credentials_origin_is_the_target():
    configuration = CrawlerConfiguration(
        Request("https://example.com:8443/app/"),
        http_credential=HttpCredential("user", "secret"),
    )
    assert configuration.browser_http_credentials() == {
        "username": "user",
        "password": "secret",
        "origin": "https://example.com:8443",
    }
    assert CrawlerConfiguration(Request("http://example.com/")).browser_http_credentials() is None


def login_page_posting_to(action: str) -> str:
    return f"""
<html><body>
  <form action="{action}" method="post">
    <input type="text" name="username">
    <input type="password" name="password">
  </form>
</body></html>
"""


@pytest.mark.asyncio
@respx.mock
async def test_form_login_refuses_foreign_host():
    """A login form (injected or not) pointing to another host must not receive the credentials."""
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="password")
    respx.get("http://wapiti.test/login").mock(
        return_value=httpx.Response(200, text=login_page_posting_to("http://evil.test/steal"))
    )
    steal_route = respx.post("http://evil.test/steal").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    result = await async_try_form_login(
        crawler_configuration, form_creds, scope=Scope(Request("http://wapiti.test/"), "folder")
    )

    assert result == (False, {}, [])
    assert not steal_route.called


@pytest.mark.asyncio
@respx.mock
async def test_form_login_refuses_base_tag_to_foreign_host():
    """<base href> is another way for the page to move a relative action to a foreign host."""
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="password")
    respx.get("http://wapiti.test/login").mock(
        return_value=httpx.Response(
            200,
            text='<html><head><base href="http://evil.test/x/"></head><body>' + login_page_posting_to("login")
        )
    )
    steal_route = respx.post("http://evil.test/x/login").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    result = await async_try_form_login(crawler_configuration, form_creds)

    assert result == (False, {}, [])
    assert not steal_route.called


@pytest.mark.asyncio
@respx.mock
async def test_form_login_external_page_posting_into_scope():
    """An external login page whose form submits to the scanned target is allowed through the scan scope."""
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://sso.test/login", username="admin", password="password")
    respx.get("http://sso.test/login").mock(
        return_value=httpx.Response(200, text=login_page_posting_to("http://wapiti.test/auth"))
    )
    auth_route = respx.post("http://wapiti.test/auth").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    is_logged_in, form, _ = await async_try_form_login(
        crawler_configuration, form_creds, scope=Scope(Request("http://wapiti.test/"), "folder")
    )

    assert is_logged_in is True
    assert form == {"login_field": "username", "password_field": "password", "submitted_to": "http://wapiti.test/auth"}
    assert auth_route.called


@pytest.mark.asyncio
@respx.mock
async def test_form_login_same_registrable_domain_is_allowed():
    """www.example.com posting to accounts.example.com is a common legitimate setup."""
    crawler_configuration = CrawlerConfiguration(Request("http://www.example.com/"))
    form_creds = FormCredential(url="http://www.example.com/login", username="admin", password="password")
    respx.get("http://www.example.com/login").mock(
        return_value=httpx.Response(200, text=login_page_posting_to("http://accounts.example.com/login"))
    )
    auth_route = respx.post("http://accounts.example.com/login").mock(
        return_value=httpx.Response(200, text=LOGGED_IN_HTML)
    )

    is_logged_in, _, _ = await async_try_form_login(crawler_configuration, form_creds)

    assert is_logged_in is True
    assert auth_route.called


@pytest.mark.asyncio
@respx.mock
async def test_form_login_follows_redirect_to_identity_provider():
    """The login page may redirect to an IdP: the form is then checked against the final page, not --form-url."""
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="password")
    respx.get("http://wapiti.test/login").mock(
        return_value=httpx.Response(302, headers={"Location": "http://wapiti.test/sso"})
    )
    respx.get("http://wapiti.test/sso").mock(
        return_value=httpx.Response(302, headers={"Location": "http://idp.test/realms/app/login"})
    )
    respx.get("http://idp.test/realms/app/login").mock(
        return_value=httpx.Response(200, text=login_page_posting_to("/realms/app/authenticate"))
    )
    idp_route = respx.post("http://idp.test/realms/app/authenticate").mock(
        return_value=httpx.Response(200, text=LOGGED_IN_HTML)
    )
    wrong_route = respx.post("http://wapiti.test/realms/app/authenticate").mock(return_value=httpx.Response(404))

    with patch("wapitiCore.net.auth.log_orange") as mock_log_orange:
        is_logged_in, form, _ = await async_try_form_login(crawler_configuration, form_creds)

    assert is_logged_in is True
    assert idp_route.called
    assert not wrong_route.called
    # The operator is told about the whole redirect chain and where the credentials went,
    # with properly formatted messages
    messages = [call.args[0].format(*call.args[1:]) for call in mock_log_orange.call_args_list]
    assert messages == [
        "[!] The login page redirected to another host: "
        "http://wapiti.test/login -> http://wapiti.test/sso -> http://idp.test/realms/app/login",
        "[!] The credentials are submitted to http://idp.test/realms/app/authenticate, "
        "which is not the host of the login URL http://wapiti.test/login",
    ]
    # And the reports show it
    assert form["submitted_to"] == "http://idp.test/realms/app/authenticate"


@pytest.mark.asyncio
@respx.mock
async def test_form_login_redirect_on_the_same_host_is_not_reported():
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="password")
    respx.get("http://wapiti.test/login").mock(
        return_value=httpx.Response(302, headers={"Location": "http://wapiti.test/auth/login"})
    )
    respx.get("http://wapiti.test/auth/login").mock(return_value=httpx.Response(200, text=LOGIN_PAGE_HTML))
    respx.post("http://wapiti.test/login").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    with patch("wapitiCore.net.auth.log_orange") as mock_log_orange:
        is_logged_in, form, _ = await async_try_form_login(crawler_configuration, form_creds)

    assert is_logged_in is True
    assert not mock_log_orange.called
    assert form["submitted_to"] == "http://wapiti.test/login"


@pytest.mark.asyncio
@respx.mock
async def test_form_login_refuses_other_port_on_same_ip():
    """Without a registrable domain, only the exact host:port of the login page (or the scope) is trusted."""
    crawler_configuration = CrawlerConfiguration(Request("http://127.0.0.1:9011/"))
    form_creds = FormCredential(url="http://127.0.0.1:9011/login", username="admin", password="password")
    respx.get("http://127.0.0.1:9011/login").mock(
        return_value=httpx.Response(200, text=login_page_posting_to("http://127.0.0.1:9015/steal"))
    )
    steal_route = respx.post("http://127.0.0.1:9015/steal").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    result = await async_try_form_login(
        crawler_configuration, form_creds, scope=Scope(Request("http://127.0.0.1:9011/"), "folder")
    )

    assert result == (False, {}, [])
    assert not steal_route.called


def test_is_login_destination_allowed_rules():
    from wapitiCore.net.auth import is_login_destination_allowed

    page = "https://www.example.com/login"
    assert is_login_destination_allowed("https://www.example.com/auth", page)
    assert is_login_destination_allowed("https://www.example.com:8443/auth", page)  # same registrable domain
    assert is_login_destination_allowed("https://accounts.example.com/auth", page)
    assert is_login_destination_allowed("http://www.example.com/auth", page)  # downgrade is warned, not refused
    assert not is_login_destination_allowed("https://example.net/auth", page)
    assert not is_login_destination_allowed("https://evil.example.net/auth", page)
    assert not is_login_destination_allowed("/auth", page)

    page = "http://127.0.0.1:9011/login"
    assert is_login_destination_allowed("http://127.0.0.1:9011/auth", page)
    assert not is_login_destination_allowed("http://127.0.0.1:9015/auth", page)
    assert not is_login_destination_allowed("http://127.0.0.2/auth", page)
    assert is_login_destination_allowed(
        "http://127.0.0.1:9015/auth", page, Scope(Request("http://127.0.0.1:9015/"), "folder")
    )


def _browser_cookie(name: str, domain: str) -> dict:
    return {"name": name, "value": f"{name}-value", "domain": domain, "path": "/", "secure": False, "httpOnly": True}


def _mock_visible_browser(mock_async_playwright, cookie_snapshots, pages_snapshots, connected=None):
    """Mock a Firefox whose context returns the given cookies then pages at each check of the waiting loop."""
    mock_context = AsyncMock()
    mock_context.cookies.side_effect = cookie_snapshots
    type(mock_context).pages = PropertyMock(side_effect=pages_snapshots)
    mock_browser = AsyncMock()
    mock_browser.new_context.return_value = mock_context
    mock_browser.is_connected = MagicMock(side_effect=connected or (lambda: True))
    mock_playwright = AsyncMock()
    mock_playwright.firefox.launch.return_value = mock_browser
    mock_async_playwright.return_value.__aenter__.return_value = mock_playwright
    return mock_playwright, mock_browser, mock_context


@pytest.fixture
def no_wait():
    with patch("wapitiCore.net.auth.BROWSER_LOGIN_POLL_INTERVAL", 0), \
            patch("wapitiCore.net.auth._enter_pressed", return_value=False):
        yield


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_window_closed(mock_async_playwright, no_wait):
    """The cookies are read once the operator has closed every window of the browser."""
    configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    mock_playwright, mock_browser, mock_context = _mock_visible_browser(
        mock_async_playwright,
        [[], [_browser_cookie("sid", "wapiti.test"), _browser_cookie("idp", "sso.test")]],
        [["login page"], []],
    )

    cookies = await authenticate_in_browser(configuration, "https://sso.test/login", "http://wapiti.test/")

    assert sorted(cookie.name for cookie in cookies) == ["idp", "sid"]
    assert configuration.cookies is cookies
    assert mock_playwright.firefox.launch.call_args.kwargs["headless"] is False
    mock_context.new_page.return_value.goto.assert_called_once()
    assert mock_context.new_page.return_value.goto.call_args.args == ("https://sso.test/login",)
    mock_browser.close.assert_called_once()


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_firefox_quit(mock_async_playwright, no_wait):
    """Quitting Firefox instead of closing its window keeps the cookies read just before."""
    configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    states = [True, False, False]
    _, mock_browser, _ = _mock_visible_browser(
        mock_async_playwright,
        [[_browser_cookie("sid", "wapiti.test")]],
        [["login page"]],
        connected=lambda: states.pop(0),
    )

    cookies = await authenticate_in_browser(configuration, "http://wapiti.test/", "http://wapiti.test/")

    assert [cookie.name for cookie in cookies] == ["sid"]
    mock_browser.close.assert_not_called()


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_no_cookie(mock_async_playwright, no_wait, caplog):
    configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    _mock_visible_browser(mock_async_playwright, [[]], [[]])

    assert await authenticate_in_browser(configuration, "http://wapiti.test/", "http://wapiti.test/") is None
    assert "holds no cookie" in caplog.text


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_no_cookie_for_target(mock_async_playwright, no_wait, caplog):
    """Cookies only for the identity provider hint at a session kept in the local storage."""
    configuration = CrawlerConfiguration(Request("http://app.wapiti.test/"))
    _mock_visible_browser(mock_async_playwright, [[_browser_cookie("idp", "sso.test")]], [[]])

    cookies = await authenticate_in_browser(configuration, "https://sso.test/", "http://app.wapiti.test/")

    assert [cookie.name for cookie in cookies] == ["idp"]
    assert "No cookie was set for app.wapiti.test" in caplog.text


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_parent_domain_cookie(mock_async_playwright, no_wait, caplog):
    configuration = CrawlerConfiguration(Request("http://app.wapiti.test/"))
    _mock_visible_browser(mock_async_playwright, [[_browser_cookie("sid", ".wapiti.test")]], [[]])

    await authenticate_in_browser(configuration, "http://app.wapiti.test/", "http://app.wapiti.test/")

    assert "No cookie was set" not in caplog.text


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_launch_failure(mock_async_playwright, caplog):
    configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    mock_playwright = AsyncMock()
    mock_playwright.firefox.launch.side_effect = PlaywrightError("Looks like you launched a headed browser\nmore")
    mock_async_playwright.return_value.__aenter__.return_value = mock_playwright

    assert await authenticate_in_browser(configuration, "http://wapiti.test/", "http://wapiti.test/") is None
    assert "Looks like you launched a headed browser" in caplog.text
    assert "more" not in caplog.text


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_page_load_failure(mock_async_playwright, no_wait, caplog):
    """The window stays open when the login page does not load, the operator may still log in."""
    configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    _, _, mock_context = _mock_visible_browser(
        mock_async_playwright, [[_browser_cookie("sid", "wapiti.test")]], [[]]
    )
    mock_context.new_page.return_value.goto.side_effect = PlaywrightError("NS_ERROR_CONNECTION_REFUSED")

    cookies = await authenticate_in_browser(configuration, "http://wapiti.test/", "http://wapiti.test/")

    assert [cookie.name for cookie in cookies] == ["sid"]
    assert "Error while loading http://wapiti.test/" in caplog.text


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_enter_pressed(mock_async_playwright, caplog):
    """Pressing Enter ends the wait even if the window is still open."""
    configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    _, mock_browser, _ = _mock_visible_browser(
        mock_async_playwright, [[_browser_cookie("sid", "wapiti.test")]], [["login page"]]
    )

    with patch("wapitiCore.net.auth._enter_pressed", return_value=True):
        cookies = await authenticate_in_browser(configuration, "http://wapiti.test/", "http://wapiti.test/")

    assert [cookie.name for cookie in cookies] == ["sid"]
    mock_browser.close.assert_called_once()


@pytest.mark.asyncio
@patch("wapitiCore.net.auth.async_playwright")
async def test_browser_login_context_gone(mock_async_playwright, no_wait, caplog):
    """The cookies cannot be read any more once Firefox is gone: the login fails."""
    configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    _mock_visible_browser(mock_async_playwright, [PlaywrightError("Target closed")], [["login page"]])

    assert await authenticate_in_browser(configuration, "http://wapiti.test/", "http://wapiti.test/") is None
    assert "holds no cookie" in caplog.text


@pytest.mark.skipif(sys.platform == "win32", reason="select() on stdin is the Unix code path")
@pytest.mark.parametrize(
    "is_tty, readable, expected",
    [
        (False, True, False),
        (True, False, False),
        (True, True, True),
    ],
)
def test_enter_pressed(is_tty, readable, expected):
    stdin = MagicMock()
    stdin.isatty.return_value = is_tty
    with patch("wapitiCore.net.auth.sys.stdin", stdin), \
            patch("wapitiCore.net.auth.select.select", return_value=([stdin] if readable else [], [], [])):
        assert _enter_pressed() is expected

    assert stdin.readline.called is expected


@pytest.mark.asyncio
@respx.mock
async def test_form_login_chain_leaving_the_host_and_coming_back():
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="password")
    respx.get("http://wapiti.test/login").mock(
        return_value=httpx.Response(302, headers={"Location": "http://idp.test/check"})
    )
    respx.get("http://idp.test/check").mock(
        return_value=httpx.Response(302, headers={"Location": "http://wapiti.test/login2"})
    )
    respx.get("http://wapiti.test/login2").mock(return_value=httpx.Response(200, text=LOGIN_PAGE_HTML))
    respx.post("http://wapiti.test/login").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    with patch("wapitiCore.net.auth.log_orange") as mock_log_orange:
        await async_try_form_login(crawler_configuration, form_creds)

    messages = [call.args[0].format(*call.args[1:]) for call in mock_log_orange.call_args_list]
    assert messages == [
        "[!] The login page redirected to another host: "
        "http://wapiti.test/login -> http://idp.test/check -> http://wapiti.test/login2",
    ]


@pytest.mark.asyncio
@respx.mock
async def test_form_login_get_form_submitted_to_has_no_default_values():
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="s3cret")
    respx.get("http://wapiti.test/login").mock(return_value=httpx.Response(200, text="""
<html><body><form action="/do" method="get">
  <input type="text" name="username" value="defuser"><input type="password" name="password">
</form></body></html>"""))
    route = respx.get(url__startswith="http://wapiti.test/do").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    _, form, _ = await async_try_form_login(crawler_configuration, form_creds)

    assert "username=admin" in str(route.calls.last.request.url)
    assert form["submitted_to"] == "http://wapiti.test/do"


@pytest.mark.asyncio
@respx.mock
async def test_form_login_post_redirected_with_its_body():
    # 307 and 308 send the request again with its body: the credentials too
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="password")
    respx.get("http://wapiti.test/login").mock(return_value=httpx.Response(200, text=LOGIN_PAGE_HTML))
    respx.post("http://wapiti.test/login").mock(
        return_value=httpx.Response(308, headers={"Location": "http://wapiti.test/login2"})
    )
    second = respx.post("http://wapiti.test/login2").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    with patch("wapitiCore.net.auth.log_orange") as mock_log_orange:
        is_logged_in, form, _ = await async_try_form_login(crawler_configuration, form_creds)

    assert is_logged_in is True
    assert b"password=password" in second.calls.last.request.content
    assert form["submitted_to"] == "http://wapiti.test/login -> http://wapiti.test/login2"
    messages = [call.args[0].format(*call.args[1:]) for call in mock_log_orange.call_args_list]
    assert messages == [
        "[!] The login request was redirected with its body: http://wapiti.test/login -> http://wapiti.test/login2"
    ]


@pytest.mark.asyncio
@respx.mock
@patch("wapitiCore.net.auth.async_playwright")
async def test_headless_login_page_redirected_to_another_host(mock_async_playwright):
    crawler_configuration = CrawlerConfiguration(Request("http://wapiti.test/"))
    form_creds = FormCredential(url="http://wapiti.test/login", username="admin", password="password")
    mock_page = AsyncMock()
    mock_page.content.return_value = login_page_posting_to("http://wapiti.test/auth")
    mock_page.url = "http://idp.test/login"
    mock_context = AsyncMock()
    mock_context.new_page.return_value = mock_page
    mock_context.cookies.return_value = []
    mock_browser = AsyncMock()
    mock_browser.new_context.return_value = mock_context
    mock_playwright = AsyncMock()
    mock_playwright.firefox.launch.return_value = mock_browser
    mock_async_playwright.return_value.__aenter__.return_value = mock_playwright
    respx.post("http://wapiti.test/auth").mock(return_value=httpx.Response(200, text=LOGGED_IN_HTML))

    with patch("wapitiCore.net.auth.log_orange") as mock_log_orange:
        await async_try_form_login(
            crawler_configuration, form_creds, headless_mode="hidden",
            scope=Scope(Request("http://wapiti.test/"), "folder"),
        )

    messages = [call.args[0].format(*call.args[1:]) for call in mock_log_orange.call_args_list]
    assert messages == ["[!] The login page redirected to another host: http://wapiti.test/login -> http://idp.test/login"]


@pytest.mark.parametrize(
    "enctype, expected",
    [
        ("multipart/form-data", "multipart/form-data"),
        ("application/x-www-form-urlencoded", "application/x-www-form-urlencoded"),
        ("text/plain", "application/x-www-form-urlencoded"),
    ],
)
def test_login_request_keeps_the_multipart_encoding(enctype, expected):
    login_form = Request(
        "http://perdu.com/login", "POST", post_params=[["user", ""], ["pw", ""]], enctype=enctype
    )
    login_request, _ = _create_login_request(login_form, "alice", 0, "secret", 1)

    assert login_request.enctype == expected
    assert login_request.post_params == [["user", "alice"], ["pw", "secret"]]


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("enctype", ["multipart/form-data", "Multipart/Form-Data"])
async def test_login_with_raw_data_decodes_the_fields_of_a_multipart_body(enctype):
    route = respx.post("http://perdu.com/login").mock(return_value=httpx.Response(200))
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    await login_with_raw_data(
        crawler_configuration,
        RawCredential("login=j%C3%A9r+my&password=a%26b%3D%2B%2541=100%&remember", "http://perdu.com/login", enctype),
    )

    request = route.calls[0].request
    boundary = request.headers["content-type"].removeprefix("multipart/form-data; boundary=").encode()
    assert request.content.replace(boundary, b"BOUNDARY") == (
        b'--BOUNDARY\r\nContent-Disposition: form-data; name="login"\r\n\r\nj\xc3\xa9r my\r\n'
        b'--BOUNDARY\r\nContent-Disposition: form-data; name="password"\r\n\r\na&b=+%41=100%\r\n'
        b'--BOUNDARY\r\nContent-Disposition: form-data; name="remember"\r\n\r\n\r\n--BOUNDARY--\r\n'
    )


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize(
    "enctype",
    [
        None,
        "application/x-www-form-urlencoded",
        "application/json",
        "text/plain",
        'application/xop+xml; type="Multipart/Related"',
    ],
)
async def test_login_with_raw_data_sends_any_other_body_as_it_is(enctype):
    route = respx.post("http://perdu.com/login").mock(return_value=httpx.Response(200))
    data = "login=a+b&password=a%26b%ZZ"
    await login_with_raw_data(
        CrawlerConfiguration(Request("http://perdu.com/")), RawCredential(data, "http://perdu.com/login", enctype)
    )

    assert route.calls[0].request.content == data.encode()
