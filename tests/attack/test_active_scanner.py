import asyncio
import inspect
import types
from pathlib import Path
from typing import Tuple
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import respx
from httpx import ConnectTimeout, RequestError

from wapitiCore.attack.active_scanner import (
    ActiveScanner,
    PassiveTeeCrawler,
    UserChoice,
    activate_method_module,
    module_to_class_name,
)
from wapitiCore.attack.attack import Attack, AttackProtocol
from wapitiCore.attack.passive_scanner import PassiveScanner
from wapitiCore.controller.exceptions import InvalidOptionValue, UpdateError
from wapitiCore.controller.wapiti import Wapiti
from wapitiCore.net import Request, Response
from wapitiCore.net.classes import CrawlerConfiguration, HttpCredential
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.sql_persister import SqlPersister

# pylint: disable=protected-access,redefined-outer-name


class MockAttack(AttackProtocol):
    def __init__(self, name, priority=0):
        self.do_get = True
        self.do_post = True
        self.name = name
        self.PRIORITY = priority

    def __repr__(self):
        return f"<MockAttack {self.name}, GET={self.do_get}, POST={self.do_post}>"


@pytest.mark.parametrize(
    "method, expected_get, expected_post",
    [
        ("", False, False),
        ("get", False, True),
        ("post", True, False),
    ],
)
def test_activate_method_module(method, expected_get, expected_post):
    module = MockAttack("whatever", 0)
    activate_method_module(module, method, False)
    assert module.do_get == expected_get
    assert module.do_post == expected_post


@pytest.mark.parametrize(
    "input_str, expected_output",
    [
        ("mod_sql_injection", "ModuleSqlInjection"),
        ("SQL_injection", "ModuleSqlInjection"),
    ],
)
def test_module_to_class_name(input_str, expected_output):
    assert module_to_class_name(input_str) == expected_output


@pytest.mark.parametrize(
    "user_input,expected_choice,should_cancel",
    [
        ("r", UserChoice.REPORT, True),
        ("n", UserChoice.NEXT, True),
        ("q", UserChoice.QUIT, True),
        ("c", UserChoice.CONTINUE, False),
    ],
)
def test_handle_user_interruption(user_input, expected_choice, should_cancel):
    scanner = ActiveScanner(MagicMock(), MagicMock())
    scanner._current_attack_task = MagicMock()
    scanner._current_attack_task.cancel = MagicMock()

    with patch("builtins.input", return_value=user_input):
        scanner.handle_user_interruption(None, None)

    assert scanner._user_choice == expected_choice
    if should_cancel:
        scanner._current_attack_task.cancel.assert_called_once()
    else:
        scanner._current_attack_task.cancel.assert_not_called()


@pytest.mark.parametrize(
    "read_error",
    [EOFError("EOF when reading a line"), RuntimeError("input(): lost sys.stdin"), OSError("Bad file descriptor")],
    ids=["closed stdin", "lost stdin", "bad stdin"],
)
def test_handle_user_interruption_without_answer_generates_the_report(read_error):
    scanner = ActiveScanner(MagicMock(), MagicMock())
    scanner._current_attack_task = MagicMock()
    scanner._current_attack_task.cancel = MagicMock()

    with patch("builtins.input", side_effect=read_error):
        scanner.handle_user_interruption(None, None)

    assert scanner._user_choice == UserChoice.REPORT
    scanner._current_attack_task.cancel.assert_called_once()


def test_second_ctrl_c_while_the_menu_waits_generates_the_report():
    scanner = ActiveScanner(MagicMock(), MagicMock())
    scanner._current_attack_task = MagicMock()
    scanner._current_attack_task.cancel = MagicMock()

    def second_ctrl_c(_prompt):
        # The signal handler runs again while input() waits
        scanner.handle_user_interruption(None, None)
        return "c"

    with patch("builtins.input", side_effect=second_ctrl_c):
        scanner.handle_user_interruption(None, None)

    # The answer typed after the second Ctrl+C is never read
    assert scanner._user_choice == UserChoice.REPORT
    scanner._current_attack_task.cancel.assert_called_once()
    # The next Ctrl+C shows the menu again
    with patch("builtins.input", return_value="c"):
        scanner.handle_user_interruption(None, None)
    assert scanner._user_choice == UserChoice.CONTINUE


def test_broken_standard_output_generates_the_report():
    scanner = ActiveScanner(MagicMock(), MagicMock())
    scanner._current_attack_task = MagicMock()
    scanner._current_attack_task.cancel = MagicMock()

    # Neither the menu nor the fallback message can be printed (output piped to a closed reader)
    with patch("builtins.print", side_effect=BrokenPipeError()), patch("builtins.input") as mock_input:
        scanner.handle_user_interruption(None, None)

    mock_input.assert_not_called()
    assert scanner._user_choice == UserChoice.REPORT
    scanner._current_attack_task.cancel.assert_called_once()


def test_second_ctrl_c_while_the_menu_is_printed_generates_the_report():
    scanner = ActiveScanner(MagicMock(), MagicMock())
    scanner._current_attack_task = MagicMock()
    scanner._current_attack_task.cancel = MagicMock()
    printed = []

    def second_ctrl_c_on_first_line(*args, **_kwargs):
        printed.append(args)
        if len(printed) == 1:
            scanner.handle_user_interruption(None, None)

    with patch("builtins.print", side_effect=second_ctrl_c_on_first_line), patch("builtins.input") as mock_input:
        scanner.handle_user_interruption(None, None)

    mock_input.assert_not_called()
    assert scanner._user_choice == UserChoice.REPORT
    scanner._current_attack_task.cancel.assert_called_once()


def test_handle_user_interruption_invalid_then_valid():
    scanner = ActiveScanner(MagicMock(), MagicMock())
    scanner._current_attack_task = MagicMock()
    scanner._current_attack_task.cancel = MagicMock()

    with patch("builtins.input", side_effect=["invalid", "q"]):
        scanner.handle_user_interruption(None, None)

    assert scanner._user_choice == UserChoice.QUIT
    scanner._current_attack_task.cancel.assert_called_once()


@pytest.mark.asyncio
@respx.mock
async def test_send_bug_report_success():
    persister = MagicMock()
    crawler_configuration = CrawlerConfiguration(Request("http://example.com/"))
    scanner = ActiveScanner(persister, crawler_configuration)

    fake_request = Request("http://example.com")
    fake_exception = RuntimeError("Boom")

    # Mock the upload endpoint
    respx.post("https://wapiti3.ovh/upload.php").mock(
        return_value=httpx.Response(200, content=b"UPLOAD_OK")
    )

    await scanner.send_bug_report(
        fake_exception, fake_exception.__traceback__, "mod_test", fake_request
    )

    # Make sure the request was successfull
    assert respx.calls.call_count == 1
    call = respx.calls.last
    assert call.request.url == "https://wapiti3.ovh/upload.php"


@pytest.mark.asyncio
@pytest.mark.parametrize("bug_reporting, uploads", [(True, 1), (False, 0)])
@respx.mock
async def test_passive_module_crash_sends_a_bug_report(bug_reporting, uploads):
    upload = respx.post("https://wapiti3.ovh/upload.php").mock(return_value=httpx.Response(200, content=b"UPLOAD_OK"))
    passive_scanner = PassiveScanner(persister=MagicMock())
    scanner = ActiveScanner(
        MagicMock(), CrawlerConfiguration(Request("http://example.com/")), passive_scanner=passive_scanner
    )
    scanner.set_bug_reporting(bug_reporting)

    module = MagicMock()
    module.name = "broken"
    module.analyze.side_effect = OverflowError("boom")
    passive_scanner._modules = {"broken": module}
    passive_scanner.set_modules({"broken": ["GET"]})

    await passive_scanner.scan(Request("http://example.com/"), MagicMock())

    assert upload.call_count == uploads
    if uploads:
        content = upload.calls.last.request.content
        assert b"OverflowError: boom" in content
        assert b"Occurred in broken" in content


@pytest.mark.asyncio
@respx.mock
async def test_send_bug_report_keeps_scan_secrets():
    # Headers, cookies and HTTP credentials given for the target must not reach the crash report server
    cookies = httpx.Cookies()
    cookies.set("jar", "JAR-SECRET", domain="wapiti3.ovh", path="/")
    crawler_configuration = CrawlerConfiguration(
        Request("http://example.com/"),
        timeout=3.0,
        proxy=None,
        http_credential=HttpCredential("admin", "BASIC-SECRET", "basic"),
        cookies=cookies.jar,
        headers={
            "Cookie": "session=COOKIE-SECRET",
            "Authorization": "Bearer JWT-SECRET",
            "X-Operator-Key": "HEADER-SECRET",
        },
    )
    scanner = ActiveScanner(MagicMock(), crawler_configuration)
    fake_exception = RuntimeError("Boom")

    respx.post("https://wapiti3.ovh/upload.php").mock(return_value=httpx.Response(200, content=b"UPLOAD_OK"))

    with patch(
        "wapitiCore.attack.active_scanner.AsyncCrawler.with_configuration",
        wraps=AsyncCrawler.with_configuration
    ) as with_configuration:
        await scanner.send_bug_report(
            fake_exception, fake_exception.__traceback__, "mod_test", Request("http://example.com")
        )

    sent = respx.calls.last.request
    assert "cookie" not in sent.headers
    assert "authorization" not in sent.headers
    assert "x-operator-key" not in sent.headers
    assert b"SECRET" not in b"".join(name + value for name, value in sent.headers.raw)

    # The certificate of the report server is checked even though the scan doesn't check the target's one
    upload_configuration = with_configuration.call_args[0][0]
    assert crawler_configuration.secure is False
    assert upload_configuration.secure is True
    assert upload_configuration.timeout == 3.0


@pytest.mark.asyncio
@respx.mock
async def test_send_bug_report_request_error():
    persister = MagicMock()
    crawler_configuration = CrawlerConfiguration(Request("http://example.com/"))
    scanner = ActiveScanner(persister, crawler_configuration)

    fake_request = Request("http://example.com")
    fake_exception = RuntimeError("Boom")

    # Fake network error
    respx.post("https://wapiti3.ovh/upload.php").mock(
        side_effect=httpx.RequestError("fail")
    )

    await scanner.send_bug_report(
        fake_exception, fake_exception.__traceback__, "mod_test", fake_request
    )

    # Make sure an attempt to send report was made
    assert respx.calls.call_count == 1


@pytest.mark.asyncio
@respx.mock
async def test_send_bug_report_content(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    crawler_configuration = CrawlerConfiguration(Request("http://example.com/"))
    scanner = ActiveScanner(MagicMock(), crawler_configuration)

    try:
        raise RuntimeError("Boom")
    except RuntimeError as exception:
        fake_exception = exception

    respx.post("https://wapiti3.ovh/upload.php").mock(return_value=httpx.Response(200, content=b"UPLOAD_OK"))

    await scanner.send_bug_report(
        fake_exception, fake_exception.__traceback__, "mod_test", Request("http://example.com/?a=1")
    )

    body = respx.calls.last.request.content
    assert b'name="crash_report"' in body
    assert b"RuntimeError: Boom" in body
    assert b"Occurred in mod_test on GET http://example.com/?a=1" in body
    assert b"Wapiti " in body
    # Nothing is written in the current directory
    assert not list(tmp_path.iterdir())


@pytest.mark.asyncio
@respx.mock
async def test_send_bug_report_writes_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    crawler_configuration = CrawlerConfiguration(Request("http://example.com/"))
    scanner = ActiveScanner(MagicMock(), crawler_configuration)
    fake_exception = RuntimeError("Boom")
    files_during_upload = []

    def upload(_request):
        # A report written to the current directory stayed there if Wapiti stopped during the upload
        files_during_upload.extend(tmp_path.iterdir())
        return httpx.Response(200, content=b"UPLOAD_OK")

    respx.post("https://wapiti3.ovh/upload.php").mock(side_effect=upload)

    await scanner.send_bug_report(
        fake_exception, fake_exception.__traceback__, "mod_test", Request("http://example.com/")
    )

    assert respx.calls.call_count == 1
    assert not files_during_upload


@patch("pathlib.Path.glob", return_value=[Path("mod_broken.py")])
@patch("wapitiCore.attack.active_scanner.import_module")
@patch("wapitiCore.main.log.logging.error")
@patch("wapitiCore.main.log.logging.exception")
def test_load_attack_modules_broken_module(
    mock_log_exc, mock_log_err, mock_import_module, _
):
    """Test that a module raising an unexpected error during class lookup is skipped."""

    # Fake module minimal
    fake_module = types.SimpleNamespace()

    # Simulate broken module
    def broken_getattr(name):
        raise RuntimeError("Simulated broken module")

    fake_module.__getattr__ = broken_getattr

    mock_import_module.return_value = fake_module

    scanner = ActiveScanner(persister=MagicMock(), crawler_configuration=MagicMock())

    # At the end, 0 modules
    assert len(scanner._modules) == 0

    # Make sure error log was called
    mock_log_err.assert_not_called()
    mock_log_exc.assert_called_with(
        "[!] Module %s seems broken and will be skipped", "mod_broken"
    )


def _updatable_modules(**updates):
    """Fake import_module: each module only has an update method, with the given side effect"""
    def fake_import(path):
        name = path.rsplit("mod_", 1)[1]
        class_name = f"Module{name.capitalize()}"
        class_ = type(class_name, (), {"__init__": lambda *args: None, "update": updates[name]})
        return types.SimpleNamespace(**{class_name: class_})
    return fake_import


@pytest.mark.parametrize(
    "error, message",
    [
        (UpdateError("HTTP 429"), "HTTP 429"),
        (RequestError("unreachable"), "unreachable"),
        # Some network errors have no message
        (ConnectTimeout(""), "ConnectTimeout"),
        (ValueError("not a database"), "not a database"),
        (OSError(28, "No space left on device"), "No space left on device"),
        (InvalidOptionValue("--wapp-url", "htp:/perdu"), "Invalid argument for option --wapp-url : htp:/perdu"),
    ],
)
@pytest.mark.asyncio
async def test_failed_update_is_reported(error, message, caplog):
    """The failure is shown without traceback, and the next modules are still updated."""
    foo, bar = AsyncMock(side_effect=error), AsyncMock()
    scanner = ActiveScanner(MagicMock(), CrawlerConfiguration(Request("http://example.com/")))
    with (
        patch("wapitiCore.attack.active_scanner.import_module", side_effect=_updatable_modules(foo=foo, bar=bar)),
        patch("wapitiCore.attack.active_scanner.log_green") as mock_log_green,
    ):
        assert await scanner.update("foo,bar") is False

    assert "Update of module foo failed: " in caplog.text
    assert message in caplog.text
    assert "Traceback" not in caplog.text
    bar.assert_awaited_once()
    # Only for bar
    mock_log_green.assert_called_once_with("Update done.")


@pytest.mark.parametrize("module_name", ["nikto", "htp", "wapp"])
@pytest.mark.asyncio
async def test_config_directory_cannot_be_created(tmp_path, module_name, caplog):
    # The parent is a file
    (tmp_path / "file").touch()
    scanner = ActiveScanner(
        MagicMock(CONFIG_DIR=str(tmp_path / "file" / "config")),
        CrawlerConfiguration(Request("http://example.com/")),
    )
    assert await scanner.update(module_name) is False
    assert f"Update of module {module_name} failed: " in caplog.text


@pytest.mark.asyncio
async def test_unexpected_update_error_is_not_hidden():
    scanner = ActiveScanner(MagicMock(), CrawlerConfiguration(Request("http://example.com/")))
    foo = AsyncMock(side_effect=AttributeError("bug"))
    with patch("wapitiCore.attack.active_scanner.import_module", side_effect=_updatable_modules(foo=foo)):
        with pytest.raises(AttributeError):
            await scanner.update("foo")


@pytest.mark.asyncio
@patch("wapitiCore.attack.active_scanner.import_module")
async def test_update_success(mock_import_module):
    """Ensure update() calls module.update when available."""
    fake_update = AsyncMock()
    mock_import_module.side_effect = _updatable_modules(foo=fake_update)

    scanner = ActiveScanner(
        MagicMock(), CrawlerConfiguration(Request("http://example.com/"))
    )
    assert await scanner.update("foo") is True

    fake_update.assert_awaited()


@pytest.mark.asyncio
@patch(
    "wapitiCore.attack.active_scanner.import_module", side_effect=ImportError("nope")
)
async def test_update_module_missing(
    _,
):
    """Ensure ImportError in update() is ignored gracefully."""
    scanner = ActiveScanner(
        MagicMock(), CrawlerConfiguration(Request("http://example.com/"))
    )

    # Should not raise, just skip silently
    await scanner.update("foo")


@pytest.fixture
def mock_persister():
    return MagicMock()


async def mock_async_generator(items):
    for item in items:
        yield item


def create_mock_request_response(
    id_prefix: str, count: int
) -> Tuple[Request, Response]:
    request = MagicMock(spec=Request)
    request.path_id = f"{id_prefix}_{count}"
    response = MagicMock(spec=Response)
    return request, response


def create_mock_data(prefix: str, count: int):
    return [create_mock_request_response(prefix, i) for i in range(count)]


@pytest.mark.asyncio
async def test_load_resources_for_module(mock_persister):
    """Test that the correct resources are loaded based on module flags."""
    scanner = ActiveScanner(
        mock_persister, CrawlerConfiguration(Request("http://example.com/"))
    )

    # Test case 1: do_get is True, do_post is False
    get_resources = create_mock_data("get", 3)
    mock_persister.get_links.return_value = mock_async_generator(get_resources)
    mock_persister.get_forms.return_value = mock_async_generator([])

    mock_module = MagicMock(spec=Attack, name="mock_module")
    mock_module.do_get = True
    mock_module.do_post = False
    mock_module.name = "mock_module"

    loaded_resources = [
        res async for res in scanner.load_resources_for_module(mock_module)
    ]

    assert loaded_resources == get_resources
    mock_persister.get_links.assert_called_once_with(attack_module="mock_module")
    mock_persister.get_forms.assert_not_called()

    # Reset mocks for the next test case
    mock_persister.reset_mock()

    # Test case 2: do_get is False, do_post is True
    post_resources = create_mock_data("post", 2)
    mock_persister.get_links.return_value = mock_async_generator([])
    mock_persister.get_forms.return_value = mock_async_generator(post_resources)

    mock_module.do_get = False
    mock_module.do_post = True

    loaded_resources = [
        res async for res in scanner.load_resources_for_module(mock_module)
    ]

    assert loaded_resources == post_resources
    mock_persister.get_links.assert_not_called()
    mock_persister.get_forms.assert_called_once_with(attack_module="mock_module")

    # Reset mocks for the next test case
    mock_persister.reset_mock()

    # Test case 3: Both do_get and do_post are True
    mock_persister.get_links.return_value = mock_async_generator(get_resources)
    mock_persister.get_forms.return_value = mock_async_generator(post_resources)

    mock_module.do_get = True
    mock_module.do_post = True

    loaded_resources = [
        res async for res in scanner.load_resources_for_module(mock_module)
    ]

    expected_resources = get_resources + post_resources
    assert loaded_resources == expected_resources
    mock_persister.get_links.assert_called_once_with(attack_module="mock_module")
    mock_persister.get_forms.assert_called_once_with(attack_module="mock_module")

    # Reset mocks for the next test case
    mock_persister.reset_mock()

    # Test case 4: Both do_get and do_post are False
    mock_persister.get_links.return_value = mock_async_generator([])
    mock_persister.get_forms.return_value = mock_async_generator([])

    mock_module.do_get = False
    mock_module.do_post = False

    loaded_resources = [
        res async for res in scanner.load_resources_for_module(mock_module)
    ]

    assert loaded_resources == []
    mock_persister.get_links.assert_not_called()
    mock_persister.get_forms.assert_not_called()


@pytest.mark.asyncio
async def test_init_attack_modules_adds_enabled_module():
    # Fake module class with proper interface
    class FakeAttack:
        name = "foo"
        PRIORITY = 10

        def __init__(self, crawler, persister, attack_options, crawler_configuration):  # pylint: disable=unused-argument
            self.crawler = crawler
            self.persister = persister

    persister = MagicMock()
    config = CrawlerConfiguration(Request("http://example.com"))
    scanner = ActiveScanner(persister, config)
    crawler = AsyncMock(spec=AsyncCrawler)

    scanner._modules = {"mod_foo": FakeAttack}
    scanner._activated_modules = {"foo": ["GET", "POST"]}

    modules = await scanner.init_attack_modules(crawler)

    assert len(modules) == 1
    assert isinstance(modules[0], FakeAttack)
    # The activate_method_module has attached attributes
    assert modules[0].do_get is True
    assert modules[0].do_post is True


@pytest.mark.asyncio
async def test_init_attack_modules_skips_disabled_module():
    class FakeAttack:
        name = "bar"
        PRIORITY = 5

        def __init__(self, *args, **kwargs):
            pass

    persister = MagicMock()
    config = CrawlerConfiguration(Request("http://example.com"))
    scanner = ActiveScanner(persister, config)
    crawler = AsyncMock(spec=AsyncCrawler)

    scanner._modules = {"mod_bar": FakeAttack}
    scanner._activated_modules = {}  # not enabled

    modules = await scanner.init_attack_modules(crawler)

    assert modules == []


@pytest.mark.asyncio
@patch("wapitiCore.main.log.logging.error")
@patch("wapitiCore.main.log.logging.exception")
async def test_init_attack_modules_handles_broken_module(mock_log_exc, mock_log_err):
    class BrokenAttack:
        name = "broken"
        PRIORITY = 1

        def __init__(self, *args, **kwargs):
            raise RuntimeError("Boom")

    persister = MagicMock()
    config = CrawlerConfiguration(Request("http://example.com"))
    scanner = ActiveScanner(persister, config)
    crawler = AsyncMock(spec=AsyncCrawler)

    scanner._modules = {"mod_broken": BrokenAttack}
    scanner._activated_modules = {"broken": ["GET"]}

    modules = await scanner.init_attack_modules(crawler)

    assert modules == []
    mock_log_err.assert_not_called()
    mock_log_exc.assert_called_with(
        "[!] Module %s seems broken and will be skipped", "mod_broken"
    )


@pytest.mark.asyncio
async def test_init_attack_modules_sorts_by_priority():
    # Define two fake modules with different PRIORITY values
    class LowPriorityAttack:
        name = "low"
        PRIORITY = 50

        def __init__(self, crawler, persister, attack_options, crawler_configuration):
            pass

    class HighPriorityAttack:
        name = "high"
        PRIORITY = 10

        def __init__(self, crawler, persister, attack_options, crawler_configuration):
            pass

    persister = MagicMock()
    config = CrawlerConfiguration(Request("http://example.com"))
    scanner = ActiveScanner(persister, config)
    crawler = AsyncMock(spec=AsyncCrawler)

    # Register both modules
    scanner._modules = {
        "mod_low": LowPriorityAttack,
        "mod_high": HighPriorityAttack,
    }
    scanner._activated_modules = {"low": ["GET"], "high": ["GET"]}

    modules = await scanner.init_attack_modules(crawler)

    # Ensure both modules are returned
    assert {m.name for m in modules} == {"low", "high"}
    # Ensure they are sorted by PRIORITY (high first, then low)
    assert [m.name for m in modules] == ["high", "low"]


@pytest.mark.asyncio
async def test_attack_wrapper_returns_early_when_task_cancelled():
    # A DB error raised while the current attack task is being cancelled (Ctrl+C)
    # must not be treated as a bug: no crash report should be sent.
    scanner = ActiveScanner(MagicMock(), MagicMock())
    task = asyncio.create_task(asyncio.sleep(3600))
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    scanner._current_attack_task = task
    assert task.cancelled()

    scanner._bug_report = True
    scanner.send_bug_report = AsyncMock()

    attack_module = MagicMock()
    attack_module.name = "test_module"
    attack_module.must_attack = AsyncMock(side_effect=Exception("db error during cancellation"))
    attack_module.attack = AsyncMock()

    request = MagicMock()
    response = MagicMock()
    attacked_ids = set()
    semaphore = asyncio.Semaphore(10)

    await scanner._attack_wrapper(attack_module, request, response, attacked_ids, semaphore)

    scanner.send_bug_report.assert_not_called()


def make_fake_attack_class(name: str, passive_scan_responses: bool):
    class FakeAttack:
        PRIORITY = 5

        def __init__(self, crawler, persister, attack_options, crawler_configuration):  # pylint: disable=unused-argument
            self.crawler = crawler

    FakeAttack.name = name
    FakeAttack.passive_scan_responses = passive_scan_responses
    return FakeAttack


@pytest.mark.asyncio
async def test_init_attack_modules_wraps_crawler_according_to_passive_scan_responses():
    config = CrawlerConfiguration(Request("http://example.com"))
    passive_scanner = MagicMock()
    scanner = ActiveScanner(MagicMock(), config, passive_scanner=passive_scanner)
    crawler = AsyncMock(spec=AsyncCrawler)

    scanner._modules = {
        "mod_injection": make_fake_attack_class("injection", passive_scan_responses=True),
        "mod_discovery": make_fake_attack_class("discovery", passive_scan_responses=False),
    }
    scanner._activated_modules = {"injection": ["GET"], "discovery": ["GET"]}

    modules = {module.name: module for module in await scanner.init_attack_modules(crawler)}

    assert isinstance(modules["injection"].crawler, PassiveTeeCrawler)
    assert modules["injection"].crawler._crawler is crawler
    assert modules["injection"].crawler._passive_scanner is passive_scanner
    # Opted-out modules get the raw crawler: no overhead at all
    assert modules["discovery"].crawler is crawler


@pytest.mark.asyncio
async def test_init_attack_modules_uses_raw_crawler_without_passive_scanner():
    config = CrawlerConfiguration(Request("http://example.com"))
    scanner = ActiveScanner(MagicMock(), config)
    crawler = AsyncMock(spec=AsyncCrawler)

    scanner._modules = {"mod_injection": make_fake_attack_class("injection", passive_scan_responses=True)}
    scanner._activated_modules = {"injection": ["GET"]}

    modules = await scanner.init_attack_modules(crawler)

    assert modules[0].crawler is crawler


def test_passive_scan_responses_opt_outs():
    """Injection modules keep the default (True). Discovery, brute-force, fingerprint and time-based
    modules opt out: listing them all forces any new module to make an explicit choice."""
    module_classes = ActiveScanner._load_attack_modules()
    assert {
        class_.name for class_ in module_classes.values() if not class_.passive_scan_responses
    } == {
        "backup", "brute_login_form", "buster", "cms", "htaccess", "htp", "methods", "network_device",
        "nikto", "printer", "redirect", "ssl", "takeover", "timesql", "wapp",
    }
    # Its error-based payload is the very case passive analysis of attack responses was added for
    assert module_classes["mod_sql"].passive_scan_responses is True


@pytest.mark.asyncio
async def test_passive_tee_crawler_scans_response_and_returns_it():
    crawler = AsyncMock(spec=AsyncCrawler)
    response = MagicMock(spec=Response)
    crawler.async_send.return_value = response
    passive_scanner = MagicMock()
    passive_scanner.scan_attack_response = AsyncMock()
    request = Request("http://example.com/?id=%27")

    tee = PassiveTeeCrawler(crawler, passive_scanner)
    result = await tee.async_send(request, follow_redirects=True, timeout=3)

    assert result is response
    crawler.async_send.assert_awaited_once_with(
        request, headers=None, follow_redirects=True, stream=False, timeout=3, allow_offsite_redirects=False, max_size=None
    )
    passive_scanner.scan_attack_response.assert_awaited_once_with(request, response)


@pytest.mark.asyncio
async def test_passive_tee_crawler_forwards_positional_headers():
    """mod_log4shell passes its malicious headers positionally."""
    crawler = AsyncMock(spec=AsyncCrawler)
    response = MagicMock(spec=Response)
    crawler.async_send.return_value = response
    passive_scanner = MagicMock()
    passive_scanner.scan_attack_response = AsyncMock()
    request = Request("http://example.com/")
    headers = {"X-Api-Version": "${jndi:ldap://example.com/a}"}

    tee = PassiveTeeCrawler(crawler, passive_scanner)
    await tee.async_send(request, headers, follow_redirects=True)

    crawler.async_send.assert_awaited_once_with(
        request, headers=headers, follow_redirects=True, stream=False, timeout=None, allow_offsite_redirects=False, max_size=None
    )
    passive_scanner.scan_attack_response.assert_awaited_once_with(request, response)


def test_passive_tee_crawler_mirrors_async_send_signature():
    """A parameter added to AsyncCrawler.async_send must be added to the tee too."""
    def parameters(function):
        return [(param.name, param.kind, param.default) for param in inspect.signature(function).parameters.values()]

    assert parameters(PassiveTeeCrawler.async_send) == parameters(AsyncCrawler.async_send)


@pytest.mark.asyncio
@patch("wapitiCore.attack.active_scanner.logging.exception")
async def test_passive_tee_crawler_never_breaks_the_attack(mock_log_exc):
    crawler = AsyncMock(spec=AsyncCrawler)
    response = MagicMock(spec=Response)
    crawler.async_send.return_value = response
    passive_scanner = MagicMock()
    passive_scanner.scan_attack_response = AsyncMock(side_effect=ValueError("broken passive module"))

    tee = PassiveTeeCrawler(crawler, passive_scanner)
    result = await tee.async_send(Request("http://example.com/"))

    assert result is response
    mock_log_exc.assert_called_once()


@pytest.mark.asyncio
async def test_passive_tee_crawler_propagates_request_errors_without_scanning():
    crawler = AsyncMock(spec=AsyncCrawler)
    crawler.async_send.side_effect = httpx.ReadTimeout("timeout")
    passive_scanner = MagicMock()
    passive_scanner.scan_attack_response = AsyncMock()

    tee = PassiveTeeCrawler(crawler, passive_scanner)
    with pytest.raises(httpx.ReadTimeout):
        await tee.async_send(Request("http://example.com/"))

    passive_scanner.scan_attack_response.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "args, kwargs",
    [
        ((), {"stream": True}),
        ((None, False, True), {}),
        ((None,), {"follow_redirects": False, "stream": True}),
    ],
    ids=["keyword", "positional", "mixed"],
)
async def test_passive_tee_crawler_does_not_consume_streamed_responses(args, kwargs):
    crawler = AsyncMock(spec=AsyncCrawler)
    passive_scanner = MagicMock()
    passive_scanner.scan_attack_response = AsyncMock()
    request = Request("http://example.com/")

    tee = PassiveTeeCrawler(crawler, passive_scanner)
    await tee.async_send(request, *args, **kwargs)

    crawler.async_send.assert_awaited_once_with(
        request, headers=None, follow_redirects=False, stream=True, timeout=None, allow_offsite_redirects=False, max_size=None
    )
    passive_scanner.scan_attack_response.assert_not_awaited()


def test_passive_tee_crawler_forwards_other_attributes():
    crawler = MagicMock()
    crawler.timeout = 7

    tee = PassiveTeeCrawler(crawler, MagicMock())

    assert tee.timeout == 7


@pytest.mark.asyncio
@pytest.mark.parametrize("user_choice", [UserChoice.CONTINUE, UserChoice.QUIT])
@patch("wapitiCore.attack.active_scanner.AsyncCrawler.with_configuration")
async def test_attack_restores_passive_state_before_and_persists_it_after_the_modules(
    mock_with_configuration, user_choice
):
    mock_with_configuration.return_value.__aenter__.return_value = AsyncMock(spec=AsyncCrawler)
    calls = []
    passive_scanner = MagicMock()
    passive_scanner.restore_state = AsyncMock(side_effect=lambda: calls.append("restore"))
    passive_scanner.persist_state = AsyncMock(side_effect=lambda: calls.append("persist"))
    persister = MagicMock()
    persister.close = AsyncMock()
    scanner = ActiveScanner(persister, MagicMock(), passive_scanner=passive_scanner)

    attack_module = MagicMock()
    attack_module.do_get, attack_module.do_post, attack_module.require = True, False, []
    scanner.init_attack_modules = AsyncMock(return_value=[attack_module])

    async def run_attack_module(_):
        calls.append("attack")
        scanner._user_choice = user_choice  # e.g. the user pressed Ctrl+C then "q"

    scanner.run_attack_module = run_attack_module

    assert await scanner.attack() is (user_choice != UserChoice.QUIT)
    # Even when quitting, the state is saved so that a later resumed attack keeps deduplicating
    assert calls == ["restore", "attack", "persist"]


YSOD_BODY = (
    "<html><head><title>Server Error in '/' Application.</title></head><body>"
    "<b>Exception Details: </b>System.Data.SqlClient.SqlException: Unclosed quotation mark.<br>"
    "<pre>[SqlException (0x80131904): Unclosed quotation mark.]\n</pre></body></html>"
)


class ModuleFakeInjection(Attack):
    """Sends a single quote in the id parameter, like an injection module would."""
    name = "fake_injection"

    async def attack(self, request: Request, response: Response):
        await self.crawler.async_send(Request("http://perdu.com/", get_params=[["id", "'"]]))


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("passive_scan_responses", [True, False], ids=["opted in", "opted out"])
async def test_stacktrace_triggered_by_a_payload_is_reported_on_the_evil_request(
    tmp_path, passive_scan_responses
):
    respx.get("http://perdu.com/", params={"id": "'"}).mock(
        return_value=httpx.Response(500, text=YSOD_BODY, headers={"content-type": "text/html"})
    )
    persister = SqlPersister(str(tmp_path / "scan.db"))
    await persister.create()
    await persister.set_root_url("http://perdu.com/")

    passive_scanner = PassiveScanner(persister=persister)
    passive_scanner.set_modules({"stacktrace_disclosure": [], "http_headers": []})
    config = CrawlerConfiguration(Request("http://perdu.com/"))
    scanner = ActiveScanner(persister, config, passive_scanner=passive_scanner)
    scanner._modules = {"mod_fake_injection": ModuleFakeInjection}
    scanner._activated_modules = {"fake_injection": ["GET"]}

    with patch.object(ModuleFakeInjection, "passive_scan_responses", passive_scan_responses):
        async with AsyncCrawler.with_configuration(config) as crawler:
            modules = await scanner.init_attack_modules(crawler)
            await modules[0].attack(Request("http://perdu.com/"), MagicMock(spec=Response))

    payloads = [payload async for payload in persister.get_payloads()]
    await persister.close()

    if not passive_scan_responses:
        assert not payloads
        return

    # Header based passive modules do not run on attack traffic
    assert [payload.module for payload in payloads] == ["stacktrace_disclosure"]
    assert payloads[0].evil_request.get_params == [["id", "'"]]
    assert payloads[0].response.status == 500


def test_controller_shares_its_passive_scanner_with_the_active_scanner(tmp_path):
    wapiti = Wapiti(Request("http://perdu.com/"), session_dir=str(tmp_path))
    assert wapiti.active_scanner._passive_scanner is wapiti.passive_scaner
