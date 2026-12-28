import os
from itertools import chain
from unittest import mock
from unittest.mock import AsyncMock

import httpx
import respx
import pytest

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_nikto import ModuleNikto
from wapitiCore.controller.exceptions import UpdateError


@pytest.mark.asyncio
@respx.mock
async def test_whole_stuff(tmp_path):
    # Lines in the format of the real database, which is downloaded as there is no local one
    database = respx.get(ModuleNikto.NIKTO_DB_URL).mock(
        return_value=httpx.Response(
            200,
            text=(
                "# Comment\n"
                '"003270","539","d","/catinfo","GET","200","","","","","May be vulnerable to a buffer overflow.","",""\n'
                '"003290","CVE-2001-0561","7","@CGIDIRSa1disp3.cgi?../../../../../../../../../../etc/passwd","GET",'
                '"root:","","","","","This CGI allows attackers read arbitrary files on the host.","",""\n'
                '"005573","","c","/phphd_downloads/common.php?phphd_real_path=@RFIURL","GET","PHP Version",'
                '"","","","","Remote File Inclusion (RFI) from RSnake\'s RFI list.","",""\n'
            )
        )
    )

    respx.get("http://perdu.com/cgi-bin/a1disp3.cgi?../../../../../../../../../../etc/passwd").mock(
        return_value=httpx.Response(200, text="root:0:0:")
    )

    respx.get("http://perdu.com/phphd_downloads/common.php?phphd_real_path=http://wapiti3.ovh/e.php").mock(
        return_value=httpx.Response(200, text="aa9d05b9ab864e169d723e9668d3dc77")
    )

    respx.route(host="perdu.com").mock(
        return_value=httpx.Response(404, text="Not found")
    )

    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)

    request = Request("http://perdu.com/")
    request.path_id = 1
    persister.get_links.return_value = chain([request])

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2, "tasks": 20}

        module = ModuleNikto(crawler, persister, options, crawler_configuration)
        module.do_get = True
        await module.attack(request)

        assert database.call_count == 1
        assert persister.add_payload.call_count == 2
        assert persister.add_payload.call_args_list[0][1]["module"] == "nikto"
        assert persister.add_payload.call_args_list[0][1]["category"] == "Potentially dangerous file"
        assert persister.add_payload.call_args_list[0][1]["request"].url == (
            "http://perdu.com/cgi-bin/a1disp3.cgi?../../../../../../../../../../etc/passwd"
        )
        assert (
                   "This CGI allows attackers read arbitrary files on the host"
               ) in persister.add_payload.call_args_list[0][1]["info"]

        assert persister.add_payload.call_args_list[1][1]["request"].url == (
            "http://perdu.com/phphd_downloads/common.php?phphd_real_path=http://wapiti3.ovh/e.php"
        )
        assert "Remote File Inclusion (RFI)" in persister.add_payload.call_args_list[1][1]["info"]

@pytest.mark.asyncio
@respx.mock
async def test_false_positives(tmp_path):
    # This one trigger a match based on content
    respx.get("http://perdu.com/opendir.php?/etc/passwd").mock(
        return_value=httpx.Response(200, text="root:0:0:")
    )
    # A lot of cases will trigger because HTTP 200 is returned instead of 404 but false positive check should block them
    respx.route(host="perdu.com").mock(
        return_value=httpx.Response(200, text="Hello there")
    )

    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)

    temp_nikto_db = os.path.join(persister.CONFIG_DIR, "temp_nikto_db")
    with open(temp_nikto_db, "w", encoding="utf-8") as fd:
        fd.writelines(
            [
                "003270,539,d,/catinfo,GET,200,,,,,May be vulnerable to a buffer overflow. Request '/catinfo?',,\n",
                "003271,5407,a,/soap/servlet/soaprouter,GET,200,,,,,Oracle 9iAS SOAP components allow anonymous,,\n",
                "003272,543,7,/opendir.php?/etc/passwd,GET,root:,,,,,This PHP-Nuke CGI allows attackers to read,,\n"
            ]
        )

    request = Request("http://perdu.com/")
    request.path_id = 1
    persister.get_links.return_value = chain([request])

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2, "tasks": 20}

        module = ModuleNikto(crawler, persister, options, crawler_configuration)
        module.do_get = True
        module.NIKTO_DB = "temp_nikto_db"
        await module.attack(request)
        os.unlink(temp_nikto_db)

        assert persister.add_payload.call_count == 1
        assert persister.add_payload.call_args_list[0][1]["module"] == "nikto"
        assert persister.add_payload.call_args_list[0][1]["category"] == "Potentially dangerous file"
        assert persister.add_payload.call_args_list[0][1]["request"].url == (
            "http://perdu.com/opendir.php?/etc/passwd"
        )
        assert (
                   "This PHP-Nuke CGI allows attackers to read"
               ) in persister.add_payload.call_args_list[0][1]["info"]


@pytest.mark.asyncio
@respx.mock
async def test_short_nikto_db_line_does_not_crash(tmp_path):
    # Lines with fewer than 12 fields (missing vuln_desc and/or post_data) should not raise IndexError.
    respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))

    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)

    temp_nikto_db = os.path.join(persister.CONFIG_DIR, "temp_nikto_db_short")
    with open(temp_nikto_db, "w", encoding="utf-8") as fd:
        # 10 fields only (indices 0-9), missing vuln_desc[10] and post_data[11]
        fd.write("003270,539,d,/catinfo,GET,200,,,,\n")

    request = Request("http://perdu.com/")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2, "tasks": 20}

        module = ModuleNikto(crawler, persister, options, crawler_configuration)
        module.do_get = True
        module.NIKTO_DB = "temp_nikto_db_short"
        await module.attack(request)
        os.unlink(temp_nikto_db)


@pytest.mark.asyncio
@respx.mock
async def test_truncated_nikto_db_lines_are_skipped(tmp_path):
    respx.route(host="perdu.com").mock(return_value=httpx.Response(404, text="Hello there"))

    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    (tmp_path / ModuleNikto.NIKTO_DB).write_text(
        # Header line, skipped by the module
        '"nikto_id","osvdb","tuning","uri","method","match","match_or","match_and","fail","fail_or","summary"\n'
        # Complete line, without description nor POST data
        '"003270","539","d","/catinfo1","GET","Hello","","","",""\n'
        # Stops before the fail conditions
        '"003271","539","d","/catinfo2","GET","Hello","","",""\n'
        # Empty match condition: found in every response
        '"003272","539","d","/catinfo3","GET","","","","",""\n'
        # Empty path
        '"003273","539","d","","GET","Hello","","","",""\n'
        # Stops before the match condition
        '"003274","539","d","/catinfo4"\n',
        encoding="utf-8",
    )

    request = Request("http://perdu.com/")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleNikto(crawler, persister, {"timeout": 10, "level": 2, "tasks": 20}, crawler_configuration)
        module.do_get = True
        await module.attack(request)

    # Only the complete line is tested, and it is reported
    paths = {call.request.url.path for call in respx.calls}
    assert "/catinfo1" in paths
    assert not paths & {"/catinfo2", "/catinfo3", "/catinfo4"}
    assert persister.add_payload.call_count == 1


async def _attack_with_line(config_dir, *fields):
    """Scan perdu.com with a database of one line. fields: path, method, 5 conditions, POST data"""
    path, method, *conditions, post_data = fields
    line = ["003270", "0", "d", path, method, *conditions, "Summary", post_data]
    (config_dir / ModuleNikto.NIKTO_DB).write_text(",".join(f'"{field}"' for field in line) + "\n", encoding="utf-8")

    persister = AsyncMock()
    persister.CONFIG_DIR = str(config_dir)
    request = Request("http://perdu.com/")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleNikto(crawler, persister, {"timeout": 10, "level": 2, "tasks": 20}, crawler_configuration)
        await module.attack(request)

    return [call[1]["request"] for call in persister.add_payload.call_args_list]


@pytest.mark.parametrize(
    "conditions, reported",
    [
        # match, match_or, match_and, fail, fail_or: the page is a 200 with the text "Welcome admin"
        (("200", "", "", "", ""), True),
        (("admin", "", "", "", ""), True),
        (("404", "", "", "", ""), False),
        (("nope", "", "", "", ""), False),
        (("nope", "200", "", "", ""), True),
        (("nope", "admin", "", "", ""), True),
        (("nope", "404", "", "", ""), False),
        (("admin", "", "200", "", ""), True),
        (("admin", "", "Welcome", "", ""), True),
        (("admin", "", "404", "", ""), False),
        (("admin", "", "nope", "", ""), False),
        (("admin", "", "", "200", ""), False),
        (("admin", "", "", "Welcome", ""), False),
        (("admin", "", "", "404", ""), True),
        (("admin", "", "", "nope", ""), True),
        (("admin", "", "", "", "200"), False),
        (("admin", "", "", "", "Welcome"), False),
        (("admin", "", "", "nope", "404"), True),
    ],
)
@pytest.mark.asyncio
@respx.mock
async def test_match_and_fail_conditions(tmp_path, conditions, reported):
    respx.get("http://perdu.com/page.php").mock(return_value=httpx.Response(200, text="Welcome admin"))
    respx.route(host="perdu.com").mock(return_value=httpx.Response(404, text="Not found"))

    findings = await _attack_with_line(tmp_path, "/page.php", "GET", *conditions, "")
    assert [request.url for request in findings] == (["http://perdu.com/page.php"] if reported else [])


@pytest.mark.asyncio
@respx.mock
async def test_post_data_is_sent(tmp_path):
    route = respx.post("http://perdu.com/cgi-bin/post-query").mock(
        side_effect=lambda request: httpx.Response(200, content=request.content)
    )

    findings = await _attack_with_line(
        tmp_path, "@CGIDIRSpost-query", "POST", "MYDATA", "", "", "", "", "MYDATA"
    )
    assert route.call_count == 1
    assert route.calls.last.request.content == b"MYDATA"
    assert [request.method for request in findings] == ["POST"]


@pytest.mark.asyncio
@respx.mock
async def test_path_without_leading_slash(tmp_path):
    respx.get("http://perdu.com/page.php").mock(return_value=httpx.Response(200, text="Welcome admin"))

    findings = await _attack_with_line(tmp_path, "page.php", "GET", "admin", "", "", "", "", "")
    assert [request.url for request in findings] == ["http://perdu.com/page.php"]


@pytest.mark.asyncio
@respx.mock
async def test_unknown_placeholder_is_skipped(tmp_path):
    target = respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Welcome admin"))

    assert await _attack_with_line(tmp_path, "@UNKNOWNpage.php", "GET", "admin", "", "", "", "", "") == []
    assert not target.called


VALID_DATABASE = (
    "# Comment\n"
    '"003270","539","d","/catinfo","GET","Hello","","","","","Summary","",""\n'
)


async def _attack_perdu(config_dir):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(config_dir)
    request = Request("http://perdu.com/")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleNikto(crawler, persister, {"timeout": 10, "level": 2, "tasks": 20}, crawler_configuration)
        await module.attack(request)

    return persister


@pytest.mark.parametrize(
    "download",
    [
        {"return_value": httpx.Response(429, text="429: Too Many Requests")},
        # The status matters even if the body looks like a database
        {"return_value": httpx.Response(500, text=VALID_DATABASE)},
        {"return_value": httpx.Response(200, text="<html>Please log in to the network</html>")},
        {"return_value": httpx.Response(200, text="<html>\n404\n</html>")},
        {"return_value": httpx.Response(200, text="")},
        # Raises csv.Error
        {"return_value": httpx.Response(200, text="<html>\rPlease log in</html>")},
        {"side_effect": httpx.ConnectError("Connection refused")},
    ],
    ids=["429", "500", "html", "html-with-number", "empty", "carriage-return", "network-error"],
)
@pytest.mark.asyncio
@respx.mock
async def test_failed_download_is_not_saved(tmp_path, caplog, download):
    database = respx.get(ModuleNikto.NIKTO_DB_URL).mock(**download)
    target = respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))

    persister = await _attack_perdu(tmp_path)
    assert database.call_count == 1
    assert "nikto database: " in caplog.text
    assert not target.called
    assert not persister.add_payload.called
    assert not (tmp_path / ModuleNikto.NIKTO_DB).exists()

    # The next scan downloads the database again
    database.mock(return_value=httpx.Response(200, text=VALID_DATABASE), side_effect=None)
    persister = await _attack_perdu(tmp_path)
    assert database.call_count == 2
    assert persister.add_payload.call_count == 1


@pytest.mark.asyncio
@respx.mock
async def test_empty_database_is_downloaded_again(tmp_path):
    # Left by a previous version after a failed download
    (tmp_path / ModuleNikto.NIKTO_DB).touch()
    respx.get(ModuleNikto.NIKTO_DB_URL).mock(return_value=httpx.Response(200, text=VALID_DATABASE))
    respx.route(host="perdu.com").mock(return_value=httpx.Response(200, text="Hello there"))

    persister = await _attack_perdu(tmp_path)
    assert persister.add_payload.call_count == 1


async def _update(config_dir):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(config_dir)
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        await ModuleNikto(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration).update()


@pytest.mark.asyncio
@respx.mock
async def test_failed_update_keeps_the_current_database(tmp_path):
    database = tmp_path / ModuleNikto.NIKTO_DB
    database.write_text(VALID_DATABASE, encoding="utf-8")
    respx.get(ModuleNikto.NIKTO_DB_URL).mock(return_value=httpx.Response(429, text="429: Too Many Requests"))

    with pytest.raises(UpdateError, match="Error downloading nikto database: HTTP 429"):
        await _update(tmp_path)
    assert database.read_text(encoding="utf-8") == VALID_DATABASE


@pytest.mark.asyncio
@respx.mock
async def test_failed_write_keeps_the_current_database(tmp_path):
    database = tmp_path / ModuleNikto.NIKTO_DB
    database.write_text(VALID_DATABASE, encoding="utf-8")
    respx.get(ModuleNikto.NIKTO_DB_URL).mock(return_value=httpx.Response(200, text=VALID_DATABASE))

    with mock.patch("wapitiCore.attack.mod_nikto.csv.writer") as mock_writer:
        mock_writer.return_value.writerows.side_effect = OSError(28, "No space left on device")
        with pytest.raises(UpdateError, match="Error writing nikto database"):
            await _update(tmp_path)

    assert database.read_text(encoding="utf-8") == VALID_DATABASE


@pytest.mark.parametrize(
    "error, network_errors",
    [
        (httpx.ReadTimeout("timeout"), 1),
        (ConnectionResetError(), 1),
        (httpx.InvalidURL("Request contains non-encodable characters"), 0),
    ],
    ids=lambda value: type(value).__name__ if isinstance(value, Exception) else "",
)
@pytest.mark.asyncio
async def test_failed_request_is_skipped(tmp_path, error, network_errors):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    crawler = AsyncMock()
    crawler.async_send.side_effect = error
    module = ModuleNikto(crawler, persister, {"timeout": 10, "level": 2}, None)

    assert await module._send_request(Request("http://perdu.com/")) == (None, None, None, None)
    assert module.network_errors == network_errors


@pytest.mark.asyncio
async def test_unexpected_error_is_not_hidden(tmp_path):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    crawler = AsyncMock()
    crawler.async_send.side_effect = AttributeError("bug")
    module = ModuleNikto(crawler, persister, {"timeout": 10, "level": 2}, None)

    with pytest.raises(AttributeError):
        await module._send_request(Request("http://perdu.com/"))
