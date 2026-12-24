# This file is part of the Wapiti project (https://wapiti-scanner.github.io)
# Copyright (C) 2021-2023 Nicolas Surribas
# Copyright (C) 2021-2024 Cyberwatch
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
# https://badssl.com/ can help to test the module
import contextlib
import ipaddress
import os
import socket
import ssl
from datetime import datetime, timezone, UTC, timedelta
import asyncio
from os.path import exists
from typing import List, Tuple, Optional, AsyncIterator
from collections import defaultdict
import xml.etree.ElementTree as ET
import re
import tempfile
import shutil

from httpx import RequestError
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend
from cryptography import x509

from wapitiCore.attack.attack import Attack
from wapitiCore.net import Request, Response
from wapitiCore.language.vulnerability import CRITICAL_LEVEL, HIGH_LEVEL, MEDIUM_LEVEL, INFO_LEVEL
from wapitiCore.main.log import log_red, log_blue, log_green, log_orange
from wapitiCore.definitions.ssl import SslInformationFinding, SslVulnerabilityFinding


def simple_precisedelta(delta: timedelta) -> str:
    """
    Return a human-readable string for a timedelta, in English.
    Keeps up to minutes precision (e.g. 'in about 3 days and 2 hours').
    """

    total_seconds = int(delta.total_seconds())
    if total_seconds < 0:
        total_seconds = abs(total_seconds)
        past = True
    else:
        past = False

    days, remainder = divmod(total_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, _ = divmod(remainder, 60)

    parts = []
    if days > 0:
        parts.append(f"{days} day{'s' if days != 1 else ''}")
    if hours > 0:
        parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
    if minutes > 0 or not parts:
        parts.append(f"{minutes} minute{'s' if minutes != 1 else ''}")

    if len(parts) > 1:
        text = ", ".join(parts[:-1]) + f" and {parts[-1]}"
    else:
        text = parts[0]

    prefix = "about "
    if past:
        return prefix + text + " ago"

    return "in " + prefix + text


def sslscan_level_to_wapiti_level(security_level: str) -> int:
    if security_level == "weak":
        return CRITICAL_LEVEL
    if security_level == "acceptable":
        return MEDIUM_LEVEL
    # Secure / Recommended / Unknown
    return INFO_LEVEL


def check_ev_certificate(cert: x509.Certificate) -> bool:
    """
    Checks if the certificate is an EV (Extended Validation) certificate.
    """
    for attribute in cert.subject:
        if attribute.oid == NameOID.ORGANIZATION_NAME:
            return True
    return False


# sslscan makes its connections one after the other, and a distant or throttling server makes each of
# them slow: 4 min 40 s were measured on badssl.com, against less than a second on a local server.
# The limit only has to stop a server that would hold sslscan forever by sending its answers byte by byte.
SSLSCAN_TIMEOUT = 1800.0
# Seconds given to each network operation (connection, TLS handshake) made to fetch the certificate.
# Connections to a server that sslscan has just been probing can take several seconds.
CERTIFICATE_TIMEOUT = 30.0


def get_certificate(hostname: str, port: int = 443, timeout: float = CERTIFICATE_TIMEOUT) -> x509.Certificate:
    """Blocking: call it from a thread."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname) as conn:
        # Without it a server accepting the connection and staying silent blocks the call forever
        conn.settimeout(timeout)
        conn.connect((hostname, port))
        cert_bin = conn.getpeercert(True)
    return x509.load_der_x509_certificate(cert_bin, default_backend())


async def run_sslscan(command: List[str], timeout: float = SSLSCAN_TIMEOUT) -> int:
    """Run sslscan without blocking the event loop and return its exit status.

    Raise TimeoutError if it is still running after `timeout` seconds. The process is killed in that
    case, and also when the scan is interrupted meanwhile."""
    process = await asyncio.create_subprocess_exec(
        *command, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL
    )
    try:
        return await asyncio.wait_for(process.wait(), timeout)
    finally:
        if process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()


def check_ocsp_must_staple(cert: x509.Certificate) -> bool:
    try:
        extension = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.5.5.7.1.24"))
        return extension is not None
    except x509.ExtensionNotFound:
        return False


def extract_altnames(altnames: str) -> List[str]:
    return [name.split(":", 1)[1] for name in re.split(r',\s*', altnames) if ":" in name]


def match_name(target: str, name: str) -> bool:
    """Tell if the name of a certificate covers target, with the rules of browsers (RFC 9525)."""
    target = target.rstrip(".").lower()
    name = name.rstrip(".").lower()

    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        pass
    else:
        # No wildcard for IP addresses, but an IPv6 address has several spellings
        try:
            return address == ipaddress.ip_address(name)
        except ValueError:
            return False

    if name.startswith("*."):
        # The wildcard stands for exactly one label: *.domain.com doesn't cover a.b.domain.com
        label, _, parent = target.partition(".")
        return bool(label) and parent == name[2:]

    return target == name


def match_address(target: str, subject: str, alt_names: List[str]) -> bool:
    return any(match_name(target, name) for name in [subject, *alt_names])


def sslscan_date_to_utc(date_str: str) -> datetime:
    dt = datetime.strptime(date_str, "%b %d %H:%M:%S %Y GMT")
    return dt.replace(tzinfo=timezone.utc)


async def process_cert_info(xml_file: str) -> AsyncIterator[Tuple[int, str]]:
    tree = ET.parse(xml_file)
    root = tree.getroot()

    ssltest = root.find(".//ssltest")
    if ssltest is None:
        return

    target = ssltest.get("sniname") or ssltest.get("host", "")

    # Extract certificate information
    for cert in root.findall(".//certificate"):
        subject = cert.findtext("subject") or ""
        message = f"Certificate subject: {subject}"
        log_blue(message)
        yield INFO_LEVEL, message

        alt_names_tag = cert.find("altnames")
        if alt_names_tag is not None and (alt_names_tag.text or "").strip():
            alt_names = extract_altnames(alt_names_tag.text)
            message = f"Alt. names: {', '.join(alt_names)}"
            log_blue(message)
            yield INFO_LEVEL, message
        else:
            alt_names = []

        message = f"Issuer: {cert.findtext('issuer') or ''}"
        log_blue(message)
        yield INFO_LEVEL, message

        if not match_address(target, subject, alt_names):
            message = "Requested hostname doesn't match those in the certificate"
            log_red(message)
            yield CRITICAL_LEVEL, message

        key = cert.find("pk")
        message = f"Key: {key.get('type')} {key.get('bits')} bits"
        log_blue(message)
        yield INFO_LEVEL, message

        message = f"Signature Algorithm: {cert.find('signature-algorithm').text}"
        log_blue(message)
        yield INFO_LEVEL, message

        if cert.find("self-signed").text == "true":
            message = (
                "Self-signed certificate detected: The certificate is not signed by a trusted Certificate Authority"
            )
            log_orange(message)
            yield MEDIUM_LEVEL, message

        not_valid_after = sslscan_date_to_utc(cert.find("not-valid-after").text)
        utcnow = datetime.now(UTC).replace(tzinfo=timezone.utc)
        if not_valid_after > utcnow:
            message = "Certificate expires " + simple_precisedelta(not_valid_after - utcnow)
            log_green(message)
            yield INFO_LEVEL, message
        else:
            message = f"Certificate has expired at {not_valid_after}"
            log_red(message)
            yield CRITICAL_LEVEL, message


async def process_cipher_suites2(xml_file: str) -> AsyncIterator[Tuple[int, str]]:
    tree = ET.parse(xml_file)
    root = tree.getroot()

    protocol_versions = set()
    # Enumerate supported protocols first
    for cipher in root.findall(".//cipher"):
        protocol_versions.add(cipher.get("sslversion"))

    # For each protocol, group ciphers by severity then raise a warning per severity
    for protocol in protocol_versions:
        log_blue(f"\nAccepted cipher suites for {protocol}:")
        group_by_severity = defaultdict(list)
        for cipher in root.findall(f".//cipher[@sslversion='{protocol}']"):
            name = cipher.get("cipher")
            strength = cipher.get("strength")
            group_by_severity[strength].append(name)

            message = f"* {name} {strength}"
            if strength == "weak":
                log_red(message)
            elif strength == "acceptable":
                log_orange(message)
            else:
                log_green(message)

        for security_level, ciphers in group_by_severity.items():
            # We are using sslscan level in the report to be consistent with output from the tool
            message = f"The following ciphers are {security_level.lower()} for {protocol}: {', '.join(sorted(ciphers))}"
            yield sslscan_level_to_wapiti_level(security_level), message


async def process_bad_protocols(xml_file: str) -> AsyncIterator[Tuple[int, str]]:
    # https://blog.mozilla.org/security/2014/10/14/the-poodle-attack-and-the-end-of-ssl-3-0/
    # https://blog.qualys.com/product-tech/2018/11/19/grade-change-for-tls-1-0-and-tls-1-1-protocols
    known_bad_protocols = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}

    tree = ET.parse(xml_file)
    root = tree.getroot()
    bad_protocols = set()
    for protocol in root.findall(".//protocol[@enabled='1']"):
        name = f"{protocol.get('type').upper()}v{protocol.get('version')}"
        if name in known_bad_protocols:
            bad_protocols.add(name)

    if bad_protocols:
        message = "The following protocols are deprecated and/or insecure and should be deactivated: " + \
                  ", ".join(sorted(bad_protocols))
        log_red(message)
        yield CRITICAL_LEVEL, message


def process_error(xml_file: str) -> str:
    if not exists(xml_file):
        return "sslscan did not generate the expected XML file"

    try:
        tree = ET.parse(xml_file)
        root = tree.getroot()
        if root.find(".//ssltest") is not None:
            # The scan ran: an error there is about a single test, the rest of the report is usable
            return ""
        error = root.find(".//error")
        # An element without children is falsy: compare to None
        if error is not None and (error.text or "").strip():
            return error.text.strip()
        return "sslscan didn't scan the server"
    except (ET.ParseError, FileNotFoundError, OSError, IOError) as exception:
        return "Error parsing sslscan XML output:" + str(exception)


async def process_vulnerabilities(xml_file: str) -> AsyncIterator[Tuple[int, str]]:
    tree = ET.parse(xml_file)
    root = tree.getroot()
    vulnerable_protocols = set()
    for protocol in root.findall(".//heartbleed[@vulnerable='1']"):
        vulnerable_protocols.add(protocol.get("sslversion"))

    if vulnerable_protocols:
        message = f"Server is vulnerable to Heartbleed attack via {', '.join(vulnerable_protocols)}"
        log_red(message)
        yield CRITICAL_LEVEL, message

    if root.find(".//compression[@supported='1']") is not None:
        message = "Server is vulnerable to CRIME attack (compression is supported)"
        log_red(message)
        yield CRITICAL_LEVEL, message

    if root.find(".//fallback[@supported='1']") is not None:
        message = "Server is vulnerable to OpenSSL CCS (CVE-2014-0224)"
        log_red(message)
        yield CRITICAL_LEVEL, message

    renegotiation = root.find(".//renegotiation")
    if renegotiation is not None:
        if int(renegotiation.get("supported")) == 0:
            message = "Server doesn't support secure renegotiations"
            log_orange(message)
            yield MEDIUM_LEVEL, message
        elif int(renegotiation.get("secure")) == 0:
            message = "Server honors client-initiated renegotiations (vulnerable to DoS attacks)"
            log_red(message)
            yield HIGH_LEVEL, message


class ModuleSsl(Attack):
    """Evaluate the security of SSL/TLS certificate configuration."""
    name = "ssl"
    passive_scan_responses = False

    def __init__(self, crawler, persister, attack_options, crawler_configuration):
        Attack.__init__(self, crawler, persister, attack_options, crawler_configuration)
        # list to ensure only one occurrence per (vulnerable url/post_keys) tuple
        self.tested_targets = set()
        self.has_sslcan = None

    async def must_attack(self, request: Request, response: Optional[Response] = None):
        if self.has_sslcan is None:
            if shutil.which("sslscan"):
                self.has_sslcan = True
            else:
                log_red("sslscan is not installed or not found in PATH, module will be skipped")
                self.has_sslcan = False

        if not self.has_sslcan:
            return False

        if request.scheme != "https":
            return False

        if response.is_directory_redirection:
            return False

        if request.hostname in self.tested_targets:
            return False

        self.tested_targets.add(request.hostname)
        return True

    async def attack(self, request: Request, response: Optional[Response] = None):
        async for level, message in self.process_sslscan(request.hostname, request.port):
            finding = SslInformationFinding if level == INFO_LEVEL else SslVulnerabilityFinding
            await self.add_payload(
                level=level,
                finding_class=finding,
                request=request,
                info=message
            )

    async def check_hsts(self, hostname: str, port: int) -> int:
        """
        Checks if the given hostname supports HSTS.
        """
        try:
            response = await self.crawler.async_send(Request(f'https://{hostname}:{port}'))
        except RequestError:
            return -1
        return int('strict-transport-security' in response.headers)

    async def check_certificate_transparency(self, cert: x509.Certificate) -> int:
        """
        Returns 1 if at least one CST exists, 0 otherwise. -1 if an error occurs.
        """
        serial_number = cert.serial_number
        try:
            # crt.sh should be able to provide JSON output, but currently it doesn't work
            # moved to that simple check instead
            response = await self.send_to_third_party(Request(f'https://crt.sh/?q={serial_number}'))
            if response.status != 200:
                return -1
            if "None found" in response.content:
                return 0
            return 1
        except RequestError:
            return -1

    async def process_cert_features(self, target: str, port: int) -> AsyncIterator[Tuple[int, str]]:
        cert = await asyncio.to_thread(get_certificate, target, port)

        if not check_ev_certificate(cert):
            message = "Certificate doesn't use Extended Validation"
            log_orange(message)
            yield MEDIUM_LEVEL, message

        # https://en.wikipedia.org/wiki/OCSP_stapling
        if not check_ocsp_must_staple(cert):
            message = "OCSP Must-Staple extension is missing"
            log_orange(message)
            yield MEDIUM_LEVEL, message

        has_sct = await self.check_certificate_transparency(cert)
        if has_sct > 0:
            message = "Certificate transparency: Yes"
            log_green(message)
            yield INFO_LEVEL, message
        elif has_sct == 0:
            message = "Certificate transparency: No"
            log_red(message)
            yield HIGH_LEVEL, message

        if await self.check_hsts(target, port) == 0:
            message = "Strict Transport Security (HSTS) is not set"
            log_red(message)
            yield HIGH_LEVEL, message

    async def process_sslscan(self, hostname: str, port: int) -> AsyncIterator[Tuple[int, str]]:
        # Closed before sslscan writes it: Windows can't remove a file that is still open
        with tempfile.NamedTemporaryFile("r", suffix=".xml", delete=False) as temp_file:
            xml_file = temp_file.name

        try:
            sslscan_command = ["sslscan", "--iana-names", "--ocsp", f"--xml={xml_file}", f"{hostname}:{port}"]
            try:
                status = await run_sslscan(sslscan_command)
            except TimeoutError:
                log_red(f"sslscan was stopped: it was still running after {SSLSCAN_TIMEOUT:.0f} seconds")
                return
            except OSError as exception:
                log_red("Error running sslscan: " + str(exception))
                return

            if status:
                log_red(f"Error running sslscan: exit status {status}")
                return

            error = process_error(xml_file)
            if error:
                log_red(error)
                return

            async for info in process_cert_info(xml_file):
                yield info
            try:
                async for info in self.process_cert_features(hostname, port):
                    yield info
            except ssl.SSLError:
                log_red("Could not get extra information about the certificate due to SSL errors")
            except OSError:
                # Timeout, name resolution, connection refused or reset...
                log_red("Could not get extra information about the certificate due to network errors")
            async for info in process_vulnerabilities(xml_file):
                yield info
            async for info in process_cipher_suites2(xml_file):
                yield info
            async for info in process_bad_protocols(xml_file):
                yield info
        finally:
            # Another process (antivirus, indexer) may still hold it on Windows
            with contextlib.suppress(OSError):
                os.unlink(xml_file)
