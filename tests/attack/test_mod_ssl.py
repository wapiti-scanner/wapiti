import asyncio
import contextlib
from multiprocessing import Process
import os
import socket
import sys
from time import monotonic, sleep
import http.server
import ssl
from unittest.mock import AsyncMock, patch
from datetime import datetime, timedelta, UTC

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa

from wapitiCore.net.classes import CrawlerConfiguration
from wapitiCore.net import Request
from wapitiCore.language.vulnerability import CRITICAL_LEVEL, HIGH_LEVEL, INFO_LEVEL, MEDIUM_LEVEL
from wapitiCore.net.crawler import AsyncCrawler
from wapitiCore.attack.mod_ssl import (
    ModuleSsl, extract_altnames,
    match_address, check_ocsp_must_staple, check_ev_certificate, process_vulnerabilities, process_bad_protocols,
    simple_precisedelta, process_error, process_cert_info, run_sslscan, get_certificate
)


def https_server(cert_directory: str):
    server_address = ("127.0.0.1", 4443)
    httpd = http.server.HTTPServer(server_address, http.server.SimpleHTTPRequestHandler)

    # Create an SSL context
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=os.path.join(cert_directory, "cert.pem"),
        keyfile=os.path.join(cert_directory, "key.pem")
    )

    # Wrap the socket with the context
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

    httpd.serve_forever()


@pytest.fixture(autouse=True)
def run_around_tests():
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    pem_directory = os.path.join(base_dir, "..", "tests/data/ssl/")

    process = Process(target=https_server, args=(pem_directory,))
    process.start()

    # Starting the process takes longer since Python 3.14 (forkserver is the default on Linux): wait for the port
    deadline = monotonic() + 10
    while True:
        try:
            with socket.create_connection(("127.0.0.1", 4443), timeout=1):
                break
        except OSError:
            if monotonic() > deadline:
                process.kill()
                raise
            sleep(.1)
    yield
    process.kill()


@pytest.mark.asyncio
@respx.mock
async def test_ssl_scanner():
    # The test HTTPS server is real, the certificate transparency lookup is not
    respx.route(host="127.0.0.1").pass_through()
    respx.get(url__startswith="https://crt.sh/?q=").mock(
        return_value=httpx.Response(200, text="<html><body>Certificate not found: None found</body></html>")
    )
    persister = AsyncMock()
    request = Request("https://127.0.0.1:4443/")
    request.path_id = 42
    crawler_configuration = CrawlerConfiguration(Request("https://127.0.0.1:4443/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleSsl(crawler, persister, options, crawler_configuration)
        await module.attack(request)

        persister.add_payload.assert_any_call(
            payload_type="additional",
            module="ssl",
            category="TLS/SSL misconfigurations",
            level=INFO_LEVEL,
            request=request,
            parameter=None,
            wstg=["WSTG-CRYP-01"],
            info="Certificate subject: yolo.com",
            response=None
        )

        persister.add_payload.assert_any_call(
            payload_type="vulnerability",
            module="ssl",
            category="TLS/SSL misconfigurations",
            level=CRITICAL_LEVEL,
            request=request,
            parameter=None,
            wstg=["WSTG-CRYP-01"],
            info="Requested hostname doesn't match those in the certificate",
            response=None
        )

        persister.add_payload.assert_any_call(
            payload_type="vulnerability",
            module="ssl",
            category="TLS/SSL misconfigurations",
            level=HIGH_LEVEL,
            request=request,
            parameter=None,
            wstg=["WSTG-CRYP-01"],
            info="Certificate transparency: No",
            response=None
        )

        persister.add_payload.assert_any_call(
            payload_type="vulnerability",
            module="ssl",
            category="TLS/SSL misconfigurations",
            level=HIGH_LEVEL,
            request=request,
            parameter=None,
            wstg=["WSTG-CRYP-01"],
            info="Strict Transport Security (HSTS) is not set",
            response=None
        )

        persister.add_payload.assert_any_call(
            payload_type="vulnerability",
            module="ssl",
            category="TLS/SSL misconfigurations",
            level=MEDIUM_LEVEL,
            request=request,
            parameter=None,
            wstg=["WSTG-CRYP-01"],
            info="Self-signed certificate detected: The certificate is not signed by a trusted Certificate Authority",
            response=None
        )


def test_extract_alt_names():
    assert ["perdu.com", "test.fr"] == extract_altnames("DNS:perdu.com,  DNS:test.fr, whatever, ")


def test_match_address():
    assert match_address("sub.domain.com", "domain.com", ["*.domain.com", "yolo"])
    assert match_address("sub.domain.com", "*.domain.com", ["yolo"])
    assert not match_address("sub.domain.com", "google.com", ["*.truc.com"])
    # A wildcard covers one label, neither more nor less
    assert not match_address("a.sub.domain.com", "*.domain.com", ["*.domain.com", "domain.com"])
    assert not match_address("domain.com", "*.domain.com", ["*.domain.com"])
    # Only the whole first label can be a wildcard
    assert not match_address("sub.domain.com", "s*.domain.com", ["sub.*.com", "*"])
    # The case is not significant
    assert match_address("sub.domain.com", "yolo", ["Sub.Domain.COM"])
    assert match_address("sub.domain.com", "yolo", ["*.Domain.COM"])
    # Names without subject
    assert not match_address("sub.domain.com", "", [])


def test_match_ip_address():
    assert match_address("192.168.1.1", "yolo", ["192.168.1.1"])
    assert not match_address("192.168.1.1", "*.168.1.1", ["192.168.1.10", "*"])
    # sslscan writes the IPv6 addresses of the certificate in full
    assert match_address("2001:db8::1", "yolo", ["2001:DB8:0:0:0:0:0:1"])
    assert not match_address("2001:db8::1", "yolo", ["2001:DB8:0:0:0:0:0:2"])


def generate_cert(include_organization_name: bool = True, include_ocsp_must_staple: bool = True):
    # Generate a private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Build the subject name
    subject_name = [
        x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(x509.NameOID.STATE_OR_PROVINCE_NAME, "California"),
        x509.NameAttribute(x509.NameOID.LOCALITY_NAME, "San Francisco"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, "mysite.com"),
    ]

    if include_organization_name:
        subject_name.append(x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "My Company"))

    # Generate a certificate
    subject = issuer = x509.Name(subject_name)

    cert_builder = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.now(UTC)
    ).not_valid_after(
        datetime.now(UTC) + timedelta(days=10)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName("localhost")]),
        critical=False,
    )

    if include_ocsp_must_staple:
        cert_builder = cert_builder.add_extension(
            x509.TLSFeature([x509.TLSFeatureType.status_request]),
            critical=False
        )

    cert = cert_builder.sign(private_key, hashes.SHA256(), default_backend())
    return cert


@pytest.mark.asyncio
@respx.mock
async def test_certificate_transparency():
    cert = generate_cert()
    respx.get(f'https://crt.sh/?q={cert.serial_number}').mock(
        # Method GET that serve as a reference
        return_value=httpx.Response(200, text="Success")
    )

    persister = AsyncMock()
    request = Request("https://127.0.0.1:4443/")
    request.path_id = 42
    crawler_configuration = CrawlerConfiguration(Request("https://127.0.0.1:4443/"), timeout=1)
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        options = {"timeout": 10, "level": 2}

        module = ModuleSsl(crawler, persister, options, crawler_configuration)
        assert 1 == await module.check_certificate_transparency(cert)


def test_ocsp():
    assert 0 == check_ocsp_must_staple(generate_cert(include_ocsp_must_staple=False))
    assert 1 == check_ocsp_must_staple(generate_cert())


def test_extended_validation():
    assert 0 == check_ev_certificate(generate_cert(include_organization_name=False))
    assert 1 == check_ev_certificate(generate_cert())


@pytest.mark.asyncio
async def test_process_vulnerabilities():
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    xml_file = os.path.join(base_dir, "..", "tests/data/ssl/broken_ssl.xml")
    results = [info async for info in process_vulnerabilities(xml_file)]
    assert [
        (4, 'Server is vulnerable to Heartbleed attack via TLSv1.0'),
        (4, 'Server is vulnerable to CRIME attack (compression is supported)'),
        (3, 'Server supports insecure renegotiations (CVE-2009-3555)')
    ] == results


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "report, expected",
    [
        # Reports of sslscan 2.1.5. OpenSSL 3.5.5 with TLS 1.2 only: supported="0" secure="0"
        ("renegotiation_tls12_only.xml", []),
        # OpenSSL 0.9.8g of Debian 5: supported="1" secure="1"
        ("renegotiation_secure.xml", []),
        # OpenSSL 0.9.8c of Debian 4, older than RFC 5746: supported="1" secure="0"
        ("renegotiation_insecure.xml", [(3, "Server supports insecure renegotiations (CVE-2009-3555)")]),
    ]
)
async def test_renegotiation(report, expected):
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    xml_file = os.path.join(base_dir, "..", "tests/data/ssl", report)
    results = [info async for info in process_vulnerabilities(xml_file)]
    assert [info for info in results if "renegotiation" in info[1]] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("supported", ["0", "1"])
async def test_fallback_scsv_is_not_a_vulnerability(tmp_path, supported):
    # sslscan writes this element for TLS_FALLBACK_SCSV, a protection against protocol downgrades
    xml_file = tmp_path / "fallback.xml"
    xml_file.write_text(
        '<document title="SSLScan Results"><ssltest host="perdu.com" sniname="perdu.com" port="443">'
        f'<fallback supported="{supported}" /><renegotiation supported="1" secure="1" /><compression supported="0" />'
        '</ssltest></document>'
    )
    assert [info async for info in process_vulnerabilities(str(xml_file))] == []


@pytest.mark.asyncio
async def test_process_bad_protocols():
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    xml_file = os.path.join(base_dir, "..", "tests/data/ssl/broken_ssl.xml")
    results = [info async for info in process_bad_protocols(xml_file)]
    assert [
       (4, 'The following protocols are deprecated and/or insecure and should be deactivated: SSLv2, TLSv1.0')
    ] == results


def _broken_ssl_xml() -> str:
    base_dir = os.path.dirname(sys.modules["wapitiCore"].__file__)
    with open(os.path.join(base_dir, "..", "tests/data/ssl/broken_ssl.xml"), encoding="utf-8") as xml_file:
        return xml_file.read()


SSLSCAN_ERROR_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<document title="SSLScan Results" version="2.1.3"><error>Could not resolve hostname broken.ssl.</error></document>'
)


@pytest.mark.asyncio
async def test_sslscan_error(tmp_path):
    xml_file = tmp_path / "error.xml"
    xml_file.write_text(SSLSCAN_ERROR_XML)
    # The error element has no children: it used to be ignored
    assert process_error(str(xml_file)) == "Could not resolve hostname broken.ssl."
    assert [info async for info in process_cert_info(str(xml_file))] == []

    xml_file.write_text(_broken_ssl_xml())
    assert process_error(str(xml_file)) == ""

    # An error about a single test doesn't discard the rest of the report
    xml_file.write_text(_broken_ssl_xml().replace(
        "<certificates>", "<error><![CDATA[Could not set cipher.]]></error>\n <certificates>"
    ))
    assert process_error(str(xml_file)) == ""
    assert (INFO_LEVEL, "Issuer: Thawte TLS RSA CA G1") in [info async for info in process_cert_info(str(xml_file))]


@pytest.mark.asyncio
async def test_process_cert_info_without_subject(tmp_path):
    xml_file = tmp_path / "no_subject.xml"
    xml_file.write_text(
        _broken_ssl_xml()
        .replace("<subject><![CDATA[broken.ssl]]></subject>", "")
        .replace("<altnames><![CDATA[DNS:whatever.ssl]]></altnames>", "<altnames/>")
    )
    results = [info async for info in process_cert_info(str(xml_file))]
    assert (INFO_LEVEL, "Issuer: Thawte TLS RSA CA G1") in results
    # Without subject nor alternative name, nothing matches the target
    assert (CRITICAL_LEVEL, "Requested hostname doesn't match those in the certificate") in results


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "network_error",
    [ConnectionRefusedError(), ConnectionResetError(), socket.timeout(), ssl.SSLError("handshake failure")],
)
async def test_process_sslscan_survives_network_errors_and_removes_its_file(network_error):
    xml_files = []

    async def fake_sslscan(command, **_kwargs):
        xml_file = next(arg for arg in command if arg.startswith("--xml=")).split("=", 1)[1]
        xml_files.append(xml_file)
        with open(xml_file, "w", encoding="utf-8") as output:
            output.write(_broken_ssl_xml())
        return 0

    crawler_configuration = CrawlerConfiguration(Request("https://broken.ssl/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleSsl(crawler, AsyncMock(), {"timeout": 10, "level": 2}, crawler_configuration)
        with patch("wapitiCore.attack.mod_ssl.run_sslscan", side_effect=fake_sslscan), \
                patch("wapitiCore.attack.mod_ssl.get_certificate", side_effect=network_error):
            results = [info async for info in module.process_sslscan("broken.ssl", 443)]

    # The certificate check is skipped, the rest of the sslscan report is still used
    assert (4, "Server is vulnerable to Heartbleed attack via TLSv1.0") in results
    assert len(xml_files) == 1
    assert not os.path.exists(xml_files[0])


@pytest.mark.asyncio
async def test_process_sslscan_removes_its_file_on_error():
    xml_files = []

    async def fake_sslscan(command, **_kwargs):
        xml_file = next(arg for arg in command if arg.startswith("--xml=")).split("=", 1)[1]
        xml_files.append(xml_file)
        with open(xml_file, "w", encoding="utf-8") as output:
            output.write(SSLSCAN_ERROR_XML)
        return 0

    crawler_configuration = CrawlerConfiguration(Request("https://broken.ssl/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleSsl(crawler, AsyncMock(), {"timeout": 10, "level": 2}, crawler_configuration)
        with patch("wapitiCore.attack.mod_ssl.run_sslscan", side_effect=fake_sslscan):
            assert [info async for info in module.process_sslscan("broken.ssl", 443)] == []

    assert len(xml_files) == 1
    assert not os.path.exists(xml_files[0])


@pytest.mark.parametrize("delta, expected", [
    (timedelta(minutes=1), "in about 1 minute"),
    (timedelta(minutes=5), "in about 5 minutes"),
    (timedelta(hours=1), "in about 1 hour"),
    (timedelta(hours=2, minutes=30), "in about 2 hours and 30 minutes"),
    (timedelta(days=1), "in about 1 day"),
    (timedelta(days=2, hours=3), "in about 2 days and 3 hours"),
    (-timedelta(minutes=1), "about 1 minute ago"),
    (-timedelta(hours=2, minutes=5), "about 2 hours and 5 minutes ago"),
    (-timedelta(days=1, hours=2), "about 1 day and 2 hours ago"),
    (timedelta(hours=1, minutes=5, seconds=42), "in about 1 hour and 5 minutes"),
    (timedelta(seconds=42), "in about 0 minutes"),
])
def test_simple_precisedelta(delta, expected):
    result = simple_precisedelta(delta)
    assert result == expected


@pytest.mark.asyncio
async def test_run_sslscan_leaves_the_event_loop_free():
    # sslscan used to run on the event loop: nothing else moved until it was over
    ticks = 0

    async def heartbeat():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.05)
            ticks += 1

    task = asyncio.create_task(heartbeat())
    try:
        status = await run_sslscan([sys.executable, "-c", "import time; time.sleep(1)"])
    finally:
        task.cancel()

    assert status == 0
    assert ticks >= 5


def _stalled_command(pid_file) -> list:
    """A process writing its pid to `pid_file` then sleeping for a minute, as a stalled sslscan."""
    code = f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
    return [sys.executable, "-c", code]


async def _wait_for_pid(pid_file) -> int:
    deadline = monotonic() + 10
    while monotonic() < deadline:
        with contextlib.suppress(OSError, ValueError):
            return int(pid_file.read_text())
        await asyncio.sleep(0.05)
    raise AssertionError("the process did not start")


def _is_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform == "win32", reason="os.kill(pid, 0) kills the process on Windows")
async def test_run_sslscan_stops_a_stalled_process(tmp_path):
    pid_file = tmp_path / "pid"
    task = asyncio.create_task(run_sslscan(_stalled_command(pid_file), timeout=2))
    pid = await _wait_for_pid(pid_file)

    with pytest.raises(TimeoutError):
        await task
    # Killed and reaped, not left behind
    assert not _is_running(pid)


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform == "win32", reason="os.kill(pid, 0) kills the process on Windows")
async def test_run_sslscan_stops_its_process_when_cancelled(tmp_path):
    # What Ctrl+C or --max-attack-time do to the running module
    pid_file = tmp_path / "pid"
    task = asyncio.create_task(run_sslscan(_stalled_command(pid_file)))
    pid = await _wait_for_pid(pid_file)

    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not _is_running(pid)


@pytest.mark.asyncio
async def test_certificate_is_fetched_off_the_event_loop():
    ticks = 0

    async def heartbeat():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.05)
            ticks += 1

    def slow_get_certificate(*_args, **_kwargs):
        sleep(1)
        raise ConnectionResetError()

    crawler_configuration = CrawlerConfiguration(Request("https://slow.ssl/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleSsl(crawler, AsyncMock(), {"timeout": 10, "level": 2}, crawler_configuration)
        task = asyncio.create_task(heartbeat())
        try:
            with patch("wapitiCore.attack.mod_ssl.get_certificate", side_effect=slow_get_certificate), \
                    pytest.raises(ConnectionResetError):
                _ = [info async for info in module.process_cert_features("slow.ssl", 443)]
        finally:
            task.cancel()

    assert ticks >= 5


@pytest.mark.asyncio
async def test_process_sslscan_gives_up_on_timeout():
    xml_files = []

    async def stalled_sslscan(command, **_kwargs):
        xml_files.append(next(arg for arg in command if arg.startswith("--xml=")).split("=", 1)[1])
        raise TimeoutError

    crawler_configuration = CrawlerConfiguration(Request("https://stalling.ssl/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleSsl(crawler, AsyncMock(), {"timeout": 10, "level": 2}, crawler_configuration)
        with patch("wapitiCore.attack.mod_ssl.run_sslscan", side_effect=stalled_sslscan):
            assert [info async for info in module.process_sslscan("stalling.ssl", 443)] == []

    assert len(xml_files) == 1
    assert not os.path.exists(xml_files[0])


def test_get_certificate_gives_up_on_a_silent_server():
    # The server accepts the connection (backlog) and never answers the TLS handshake
    with socket.socket(socket.AF_INET) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        start = monotonic()
        with pytest.raises(socket.timeout):
            get_certificate("127.0.0.1", server.getsockname()[1], timeout=0.5)
        assert monotonic() - start < 10


@pytest.mark.asyncio
@pytest.mark.parametrize("hostname, expected", [("::1", "[::1]:443"), ("127.0.0.1", "127.0.0.1:443")])
async def test_process_sslscan_puts_brackets_around_ipv6(hostname, expected):
    commands = []

    async def fake_sslscan(command):
        commands.append(command)
        return 1

    crawler_configuration = CrawlerConfiguration(Request("https://example.com/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleSsl(crawler, AsyncMock(), {"timeout": 10, "level": 2}, crawler_configuration)
        with patch("wapitiCore.attack.mod_ssl.run_sslscan", side_effect=fake_sslscan):
            assert [info async for info in module.process_sslscan(hostname, 443)] == []

    assert commands[0][-1] == expected


@pytest.mark.asyncio
@respx.mock
async def test_check_hsts_ipv6():
    respx.get("https://[::1]:8443/").mock(
        return_value=httpx.Response(200, headers={"Strict-Transport-Security": "max-age=31536000"})
    )
    crawler_configuration = CrawlerConfiguration(Request("https://[::1]:8443/"))
    async with AsyncCrawler.with_configuration(crawler_configuration) as crawler:
        module = ModuleSsl(crawler, AsyncMock(), {"timeout": 10, "level": 2}, crawler_configuration)
        assert await module.check_hsts("::1", 8443) == 1


def test_get_certificate_tries_every_address_of_the_resolver():
    # localhost may resolve to ::1 first while the server only listens on 127.0.0.1
    addresses = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 4443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 4443)),
    ]
    with patch("socket.getaddrinfo", return_value=addresses) as getaddrinfo:
        assert get_certificate("localhost", 4443).subject

    assert getaddrinfo.call_args.args[2] == socket.AF_UNSPEC
