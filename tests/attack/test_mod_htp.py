import asyncio
import json
import os
import sqlite3
import tempfile
from unittest.mock import patch, PropertyMock, AsyncMock

import httpx
import pytest
import respx

from wapitiCore.attack.mod_htp import ModuleHtp, get_matching_versions
from wapitiCore.controller.exceptions import UpdateError
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request

# pylint: disable=protected-access


@pytest.mark.asyncio
@respx.mock
async def test_must_attack():
    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}
        module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)

        assert await module_htp.must_attack(Request("http://perdu.com", method="POST")) is False
        assert await module_htp.must_attack(Request("http://perdu.com", method="GET")) is True


@pytest.mark.asyncio
@respx.mock
async def test_analyze_file_detection():
    respx.get("http://perdu.com/").mock(
        return_value=httpx.Response(
            200,
            text="foobar"
        )
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1

    techno = "techno"
    techno_versions = {"versions": ["1.2", "1.2.1"]}

    with patch.object(ModuleHtp, "_find_technology", return_value=(techno, json.dumps(techno_versions))):
        crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            options = {"timeout": 10, "level": 2}
            module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)

            found_technology = await module_htp._analyze_file(Request("http://perdu.com/"))

            assert found_technology
            assert techno_versions == json.loads(found_technology[1])


@pytest.mark.asyncio
@respx.mock
async def test_analyze_file_no_detection():
    respx.get("http://perdu.com/").mock(
        return_value=httpx.Response(
            200,
            text="foobar"
        )
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1

    with patch.object(ModuleHtp, "_find_technology", return_value=None):
        crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            options = {"timeout": 10, "level": 2}
            module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)

            assert await module_htp._analyze_file(Request("http://perdu.com")) is None


@pytest.mark.asyncio
@respx.mock
async def test_analyze_file_none_content():
    respx.get("http://perdu.com/").mock(
        return_value=None
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}
        module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)

        assert await module_htp._analyze_file(Request("http://perdu.com")) is None


@pytest.mark.asyncio
@respx.mock
async def test_analyze_file_request_error():
    respx.get("http://perdu.com/").mock(
        side_effect=httpx.RequestError("error")
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1

    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}
        module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)

        found_technology = await module_htp._analyze_file(Request("http://perdu.com"))

        assert found_technology is None
        assert module_htp.network_errors == 1


@pytest.mark.asyncio
@respx.mock
async def test_finish_no_technologies():
    respx.get("http://perdu.com/").mock(
        return_value=httpx.Response(
            200,
            text="foobar"
        )
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")

    request = Request("http://perdu.com/")
    request.path_id = 1

    with patch("wapitiCore.attack.mod_htp.ModuleHtp.add_info", autospec=True) as mock_add_info, \
            patch.object(ModuleHtp, "_db", new_callable=PropertyMock) as mock_db:
        crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            options = {"timeout": 10, "level": 2}
            module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)

            await module_htp.finish()

            mock_db.assert_called()
            mock_add_info.assert_not_called()


@pytest.mark.asyncio
@respx.mock
async def test_finish_one_range():
    respx.get("http://perdu.com/").mock(
        return_value=httpx.Response(
            200,
            text="foobar"
        )
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")
    persister.get_root_url.return_value = "http://perdu.com/"

    request = Request("http://perdu.com/")
    request.path_id = 1

    techno = "techno"

    versions = ["1.0", "1.1", "1.2", "1.2.1", "1.3", "1.4"]

    with patch.object(ModuleHtp, "_db", new_callable=PropertyMock), \
            patch.object(ModuleHtp, "_get_versions", return_value=versions):
        crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            options = {"timeout": 10, "level": 2}
            module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)
            module_htp._root_url = "http://perdu.com/"

            module_htp.tech_versions[techno] = [["1.2", "1.2.1", "1.3"]]

            await module_htp.finish()

            assert persister.add_payload.call_count
            assert persister.add_payload.call_args_list[0][1]["module"] == "htp"
            assert persister.add_payload.call_args_list[0][1]["payload_type"] == "vulnerability"
            assert persister.add_payload.call_args_list[0][1]["category"] == "Fingerprint web server"
            assert persister.add_payload.call_args_list[0][1]["level"] == 0
            assert persister.add_payload.call_args_list[0][1]["info"] == (
                '{"name": "techno", "versions": ["1.2", "1.2.1", "1.3"]}'
            )
            assert persister.add_payload.call_args_list[0][1]["wstg"] == ['WSTG-INFO-02']


@pytest.mark.asyncio
@respx.mock
async def test_finish_two_ranges():
    respx.get("http://perdu.com/").mock(
        return_value=httpx.Response(
            200,
            text="foobar"
        )
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")
    persister.get_root_url.return_value = "http://perdu.com/"

    request = Request("http://perdu.com/")
    request.path_id = 1

    techno = "techno"

    versions = ["1.0", "1.1", "1.2", "1.2.1", "1.3", "1.4", "1.5", "1.6"]

    with patch.object(ModuleHtp, "_db", new_callable=PropertyMock), \
            patch.object(ModuleHtp, "_get_versions", return_value=versions):
        crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            options = {"timeout": 10, "level": 2}
            module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)
            module_htp._root_url = "http://perdu.com/"

            module_htp.tech_versions[techno] = [["1.2", "1.2.1", "1.3"], ["1.3", "1.4"], ["1.5", "1.5"], ["1.0", "1.2"]]

            await module_htp.finish()

            assert persister.add_payload.call_count
            assert persister.add_payload.call_args_list[0][1]["module"] == "htp"
            assert persister.add_payload.call_args_list[0][1]["payload_type"] == "vulnerability"
            assert persister.add_payload.call_args_list[0][1]["category"] == "Fingerprint web server"
            assert persister.add_payload.call_args_list[0][1]["level"] == 0
            assert persister.add_payload.call_args_list[0][1]["info"] == (
                '{"name": "techno", "versions": ["1.0", "1.1", "1.2", "1.2.1", "1.3", "1.4", "1.5"]}'
            )
            assert persister.add_payload.call_args_list[0][1]["wstg"] == ['WSTG-INFO-02']
            assert persister.add_payload.call_args_list[0][1]["request"] ==Request("http://perdu.com/")


@pytest.mark.asyncio
@respx.mock
async def test_root_attack_root_url():
    target_url = "http://perdu.com/"

    respx.get(target_url).mock(
        return_value=httpx.Response(
            200,
            text="foobar"
        )
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")
    persister.get_root_url.return_value = "http://perdu.com/"

    request = Request(target_url)
    request.path_id = 1

    static_files = [
        "README.md",
        "index.html"
    ]

    with patch.object(
            ModuleHtp, "_get_static_files", return_value=static_files, autospec=True
    ) as mock_get_static_files, \
            patch.object(
                ModuleHtp, "_analyze_file", autospec=True
            ) as mock_analyze_file, \
            patch.object(
                ModuleHtp, "_init_db", autospec=True
            ) as mock_init_db:
        crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            options = {"timeout": 10, "level": 2, "tasks": 20}
            module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)
            module_htp._root_url = target_url
            target_request = Request(target_url)
            mock_analyze_file.return_value = None

            await module_htp.attack(target_request)

            mock_get_static_files.assert_called_once()
            mock_init_db.assert_called_once()
            assert mock_analyze_file.call_count == 3


@pytest.mark.asyncio
@respx.mock
async def test_attack():
    target_url = "http://perdu.com/"

    respx.get(target_url).mock(
        return_value=httpx.Response(
            200,
            text="foobar"
        )
    )

    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    base_dir = os.path.join(home_dir, ".wapiti")
    persister.CONFIG_DIR = os.path.join(base_dir, "config")
    persister.get_root_url.return_value = "http://perdu.com/"

    request = Request(target_url)
    request.path_id = 1

    static_files = [
        "README.md",
        "index.html"
    ]

    future_init_db = asyncio.Future()
    future_init_db.set_result(True)

    with patch.object(
            ModuleHtp, "_get_static_files", return_value=static_files, autospec=True
    ) as mock_get_static_files, \
            patch.object(
                ModuleHtp, "_analyze_file", autospec=True
            ) as mock_analyze_file, \
            patch.object(ModuleHtp, "_init_db", return_value=future_init_db):
        crawler_configuration = CrawlerConfiguration(Request(target_url))
        async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
            options = {"timeout": 10, "level": 2, "tasks": 20}
            module_htp = ModuleHtp(crawler, persister, options, crawler_configuration)
            module_htp._root_url = target_url
            target_request = Request(target_url + "index.html")
            options = {"timeout": 10, "level": 2, "tasks": 20}
            mock_analyze_file.return_value = None

            await module_htp.attack(target_request)

            mock_get_static_files.assert_not_called()
            assert mock_analyze_file.call_count == 1


@pytest.mark.parametrize(
    "known_versions, detected_versions, matching_versions",
    [
        [
            ["1.0", "1.1", "1.2", "1.3", "1.3.1"],
            [["1.1", "1.3"], ["1.2", "1.3.1"]],
            ["1.1", "1.2", "1.3", "1.3.1"],
        ],
        [
            ["1.0", "1.1", "1.2", "1.2.1", "1.3", "1.4", "1.5", "1.6"],
            [["1.2", "1.2.1", "1.3"], ["1.3", "1.4"], ["1.5", "1.5"], ["1.0", "1.2"]],
            ["1.0", "1.1", "1.2", "1.2.1", "1.3", "1.4", "1.5"],
        ],
        [
            ["1.0", "1.1", "1.2", "1.2.1", "1.3", "1.3.1"],
            [["0.7", "1.3"], ["1.2", "1.4"]],
            ["1.2", "1.2.1", "1.3"],
        ],
        [
            ["0.8", "1.1", "1.2", "1.2.1", "1.3", "1.3.1"],
            [["0.7", "1.3"], ["1.3.2", "1.4"]],
            ["1.3"],
        ],
        [
            ["1.0", "1.1", "1.2", "1.2.1", "1.3", "1.3.1"],
            [["0.7", "0.8"], ["1.3.2", "1.4"]],
            [],
        ],
    ],
    ids=[
        "regular test #1",
        "regular test #2",
        "missing start end end of range",
        "only one matching version",
        "no matching version",
    ]
)
def test_get_matching_technology_versions(known_versions, detected_versions, matching_versions):
    assert matching_versions == get_matching_versions(known_versions, detected_versions)


def _make_module_htp():
    persister = AsyncMock()
    home_dir = os.getenv("HOME") or os.getenv("USERPROFILE") or "/home"
    persister.CONFIG_DIR = os.path.join(home_dir, ".wapiti", "config")
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    return persister, crawler_configuration


@pytest.mark.asyncio
async def test_verify_htp_database_missing_file_triggers_download():
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with patch.object(module_htp, "update", new_callable=AsyncMock) as mock_update:
            await module_htp._verify_htp_database("/nonexistent/path/hashtheplanet.db")
            mock_update.assert_called_once()


@pytest.mark.asyncio
async def test_verify_htp_database_corrupted_file_triggers_download():
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            f.write(b"this is not a sqlite database")
            tmp_path = f.name
        try:
            with patch.object(module_htp, "update", new_callable=AsyncMock) as mock_update:
                await module_htp._verify_htp_database(tmp_path)
                mock_update.assert_called_once()
        finally:
            os.unlink(tmp_path)


@pytest.mark.asyncio
async def test_verify_htp_database_missing_table_triggers_download():
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            tmp_path = f.name
        db = sqlite3.connect(tmp_path)
        db.execute("CREATE TABLE Foo (id INTEGER PRIMARY KEY)")
        db.close()
        try:
            with patch.object(module_htp, "update", new_callable=AsyncMock) as mock_update:
                await module_htp._verify_htp_database(tmp_path)
                mock_update.assert_called_once()
        finally:
            os.unlink(tmp_path)


@pytest.mark.asyncio
async def test_verify_htp_database_valid_db_no_download():
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
            tmp_path = f.name
        db = sqlite3.connect(tmp_path)
        db.execute("CREATE TABLE Hash (hash TEXT, technology TEXT, versions TEXT)")
        db.close()
        try:
            with patch.object(module_htp, "update", new_callable=AsyncMock) as mock_update:
                await module_htp._verify_htp_database(tmp_path)
                mock_update.assert_not_called()
        finally:
            os.unlink(tmp_path)


@pytest.mark.asyncio
async def test_init_db_skips_the_module_when_the_download_fails(tmp_path):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        # GIVEN no local database and a download that fails (the error is only logged by update)
        with patch.object(module_htp, "_build_htp_database", side_effect=IOError("HTTP 403")) as mock_build, \
                patch.object(module_htp, "_analyze_file", new_callable=AsyncMock) as mock_analyze_file:
            # WHEN the module attacks two requests
            await module_htp.attack(Request("http://perdu.com/"))
            # THEN it gives up once instead of failing on every request
            assert module_htp.finished
            assert not await module_htp.must_attack(Request("http://perdu.com/page"))
            await module_htp.attack(Request("http://perdu.com/page"))

            mock_build.assert_called_once()
            mock_analyze_file.assert_not_called()
            persister.get_root_url.assert_not_called()
            # AND finish has nothing to report
            await module_htp.finish()
            persister.add_payload.assert_not_called()


@pytest.mark.asyncio
async def test_init_db_skips_the_module_when_the_database_stays_broken(tmp_path):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    (tmp_path / ModuleHtp.HTP_DATABASE).write_bytes(b"this is not a sqlite database")
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        # A failed rebuild keeps the broken file in place
        with patch.object(
            module_htp, "_build_htp_database", side_effect=httpx.ConnectError("unreachable")
        ) as mock_build:
            assert await module_htp._init_db() is False

        mock_build.assert_called_once()
        assert module_htp.finished
        assert module_htp._db is None


@pytest.mark.asyncio
async def test_update_reports_network_errors(tmp_path):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        # wapiti --update must not say "Update done." after a network error
        with patch.object(module_htp, "_build_htp_database", side_effect=httpx.ConnectError("unreachable")):
            with pytest.raises(httpx.ConnectError):
                await module_htp.update()


@pytest.mark.asyncio
async def test_init_db_opens_a_downloaded_database(tmp_path):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))

    async def build(path):
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE Hash (hash TEXT, technology TEXT, versions TEXT)")
        db.close()

    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with patch.object(module_htp, "_build_htp_database", side_effect=build):
            assert await module_htp._init_db() is True

        assert not module_htp.finished
        assert module_htp._find_technology(b"foobar") is None
        module_htp._db.close()


@pytest.mark.asyncio
@respx.mock
async def test_fetch_json_non_200_raises():
    respx.get("https://example.com/file.json").mock(
        return_value=httpx.Response(404, text="Not Found")
    )
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with pytest.raises(IOError):
            await module_htp._fetch_json("https://example.com/file.json")



@pytest.mark.parametrize("content", ['["assets"]', '"x"', "[" * 200_000 + "]" * 200_000], ids=["list", "string", "nested"])
@pytest.mark.asyncio
@respx.mock
async def test_fetch_json_not_an_object_raises(content):
    respx.get("https://example.com/file.json").mock(return_value=httpx.Response(200, text=content))
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with pytest.raises(IOError):
            await module_htp._fetch_json("https://example.com/file.json")

# A minimal HashThePlanet release: one technology, two versions, one static file and one non-static file
RELEASE_API_URL = "https://api.github.com/repos/Cyberwatch/HashThePlanet/releases/latest"
JQUERY_ASSET_URL = "https://github.com/Cyberwatch/HashThePlanet/releases/download/latest/jquery_hash_files.json"

RELEASE_JSON = {
    "assets": [
        {"name": "jquery_hash_files.json", "browser_download_url": JQUERY_ASSET_URL},
        {"name": "source_code.zip", "browser_download_url": "https://example.com/ignored.zip"},
    ]
}

JQUERY_HASH_FILE = {
    "_meta": {"format_version": 2, "sorted_versions": ["1.0", "1.1", "1.2"]},
    "files": {
        "dist/jquery.js": {"aaaa": ["1.0"], "bbbb": ["1.1", "1.2"]},
        "README.md": {"cccc": ["1.2"]},
    },
}


@pytest.mark.asyncio
@respx.mock
async def test_build_htp_database_creates_usable_db():
    respx.get(RELEASE_API_URL).mock(return_value=httpx.Response(200, json=RELEASE_JSON))
    respx.get(JQUERY_ASSET_URL).mock(return_value=httpx.Response(200, json=JQUERY_HASH_FILE))
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = os.path.join(tmp_dir, "hashtheplanet.db")
            await module_htp._build_htp_database(db_path)

            assert os.path.exists(db_path)
            assert not os.path.exists(db_path + ".tmp")

            db = sqlite3.connect(db_path)
            # Versions are stored in sorted order so a range can be rebuilt
            assert [row[0] for row in db.execute(
                "SELECT version FROM Version WHERE technology='jquery' ORDER BY rowid"
            )] == ["1.0", "1.1", "1.2"]

            # A hash resolves to its technology, and the versions column decodes the way the reader expects
            tech, versions = db.execute("SELECT technology, versions FROM Hash WHERE hash='bbbb'").fetchone()
            assert tech == "jquery"
            assert json.loads(json.loads(versions))["versions"] == ["1.1", "1.2"]

            # Every file path is kept, static or not; the static-file query filters them later
            assert {row[0] for row in db.execute("SELECT path FROM File")} == {"dist/jquery.js", "README.md"}
            db.close()


@pytest.mark.asyncio
@respx.mock
async def test_build_htp_database_no_asset_raises():
    respx.get(RELEASE_API_URL).mock(return_value=httpx.Response(200, json={"assets": []}))
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with tempfile.TemporaryDirectory() as tmp_dir:
            with pytest.raises(IOError):
                await module_htp._build_htp_database(os.path.join(tmp_dir, "hashtheplanet.db"))


@pytest.mark.asyncio
@respx.mock
async def test_build_htp_database_keeps_previous_db_on_failure():
    # The release lists an asset, but downloading it fails: the existing database must be left untouched
    respx.get(RELEASE_API_URL).mock(return_value=httpx.Response(200, json=RELEASE_JSON))
    respx.get(JQUERY_ASSET_URL).mock(return_value=httpx.Response(500, text="boom"))
    persister, crawler_configuration = _make_module_htp()
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with tempfile.TemporaryDirectory() as tmp_dir:
            db_path = os.path.join(tmp_dir, "hashtheplanet.db")
            with open(db_path, "wb") as file:
                file.write(b"previous database")

            with pytest.raises(IOError):
                await module_htp._build_htp_database(db_path)

            with open(db_path, "rb") as file:
                assert file.read() == b"previous database"
            assert not os.path.exists(db_path + ".tmp")


@pytest.mark.parametrize("error", [IOError("HTTP 403"), ValueError("bad"), sqlite3.Error("locked")])
@pytest.mark.asyncio
async def test_failed_update_raises_update_error(tmp_path, error):
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module_htp = ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration)
        with patch.object(module_htp, "_build_htp_database", side_effect=error):
            with pytest.raises(UpdateError):
                await module_htp.update()

            # A scan goes on without the module
            assert not await module_htp._init_db()


ASSET_URL = "https://github.com/Cyberwatch/HashThePlanet/releases/download/1/foo_hash_files.json"
ASSETS = [{"name": "foo_hash_files.json", "browser_download_url": ASSET_URL}]


@pytest.mark.parametrize(
    "release, hash_file",
    [
        ({"assets": None}, {}),
        ({"assets": ["foo_hash_files.json"]}, {}),
        ({"assets": [{"name": None}, {"name": "foo_hash_files.json"}]}, {}),
        ({"assets": ASSETS}, {"files": ["a"]}),
        ({"assets": ASSETS}, {"files": {"a": None}}),
        ({"assets": ASSETS}, {"_meta": None}),
        ({"assets": ASSETS}, {"_meta": {"sorted_versions": None}}),
    ],
)
@pytest.mark.asyncio
@respx.mock
async def test_update_with_malformed_release(tmp_path, release, hash_file):
    respx.get(ModuleHtp.HTP_RELEASE_API_URL).mock(return_value=httpx.Response(200, json=release))
    respx.get(ASSET_URL).mock(return_value=httpx.Response(200, json=hash_file))
    persister = AsyncMock()
    persister.CONFIG_DIR = str(tmp_path)
    crawler_configuration = CrawlerConfiguration(Request("http://perdu.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        with pytest.raises(UpdateError):
            await ModuleHtp(crawler, persister, {"timeout": 10, "level": 2}, crawler_configuration).update()

    assert not list(tmp_path.iterdir())
