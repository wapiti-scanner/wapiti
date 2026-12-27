import os
from itertools import chain
from unittest.mock import AsyncMock

import httpx2
import respx2
import pytest

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_nikto import ModuleNikto


@pytest.mark.internet
@pytest.mark.asyncio
@respx2.mock
async def test_whole_stuff():
    # Test attacking all kind of parameter without crashing
    respx2.route(host="raw.githubusercontent.com").pass_through()

    respx2.get("http://perdu.com/cgi-bin/a1disp3.cgi?../../../../../../../../../../etc/passwd").mock(
        return_value=httpx2.Response(200, text="root:0:0:")
    )

    respx2.get("http://perdu.com/phphd_downloads/common.php?phphd_real_path=http://wapiti3.ovh/e.php").mock(
        return_value=httpx2.Response(200, text="aa9d05b9ab864e169d723e9668d3dc77")
    )

    respx2.route(host="perdu.com").mock(
        return_value=httpx2.Response(404, text="Not found")
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1
    persister.get_links.return_value = chain([request])

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2, "tasks": 20}

        module = ModuleNikto(crawler, persister, options, crawler_configuration)
        module.do_get = True
        await module.attack(request)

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

@pytest.mark.internet
@pytest.mark.asyncio
@respx2.mock
async def test_false_positives():
    respx2.route(host="raw.githubusercontent.com").pass_through()

    # This one trigger a match based on content
    respx2.get("http://perdu.com/opendir.php?/etc/passwd").mock(
        return_value=httpx2.Response(200, text="root:0:0:")
    )
    # A lot of cases will trigger because HTTP 200 is returned instead of 404 but false positive check should block them
    respx2.route(host="perdu.com").mock(
        return_value=httpx2.Response(200, text="Hello there")
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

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
@respx2.mock
async def test_short_nikto_db_line_does_not_crash():
    # Lines with fewer than 12 fields (missing vuln_desc and/or post_data) should not raise IndexError.
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(200, text="Hello there"))

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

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
@respx2.mock
async def test_truncated_nikto_db_lines_are_skipped(tmp_path):
    respx2.route(host="perdu.com").mock(return_value=httpx2.Response(404, text="Hello there"))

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
    paths = {call.request.url.path for call in respx2.calls}
    assert "/catinfo1" in paths
    assert not paths & {"/catinfo2", "/catinfo3", "/catinfo4"}
    assert persister.add_payload.call_count == 1
