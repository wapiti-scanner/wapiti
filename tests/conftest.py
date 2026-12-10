"""Keep the unit tests off the Internet.

Every connection or name resolution outside the loopback interface is refused, and the test that tried it fails,
even if the code under test swallowed the error. Mock the remote server with respx instead: a real request makes
a test slow, flaky and dependent on a third-party service.

Tests marked with @pytest.mark.internet are let through: they still download the databases of the wapp and nikto
modules and the CVE indexes from GitHub. Don't add new ones.
"""
import ipaddress
import socket

import pytest

_original_connect = socket.socket.connect
_original_connect_ex = socket.socket.connect_ex
_original_getaddrinfo = socket.getaddrinfo
_attempts = []
_allowed = {"internet": False}


def _is_local(host) -> bool:
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode(errors="replace")
    host = host.strip("[]")
    if host in ("", "localhost") or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _check_address(sock: socket.socket, address):
    if _allowed["internet"] or sock.family == getattr(socket, "AF_UNIX", None):
        return
    host = address[0] if isinstance(address, tuple) else address
    if not _is_local(host):
        _attempts.append(f"connection to {address!r}")
        raise OSError(f"Unit tests can't reach {address!r}: mock it with respx")


def _guarded_connect(self, address):
    _check_address(self, address)
    return _original_connect(self, address)


def _guarded_connect_ex(self, address):
    _check_address(self, address)
    return _original_connect_ex(self, address)


def _guarded_getaddrinfo(host, *args, **kwargs):
    if not _allowed["internet"] and not _is_local(host):
        _attempts.append(f"resolution of {host!r}")
        raise socket.gaierror(socket.EAI_NONAME, f"Unit tests can't resolve {host!r}: mock it with respx")
    return _original_getaddrinfo(host, *args, **kwargs)


socket.socket.connect = _guarded_connect
socket.socket.connect_ex = _guarded_connect_ex
socket.getaddrinfo = _guarded_getaddrinfo


def pytest_configure(config):
    config.addinivalue_line("markers", "internet: the test reaches the Internet (GitHub downloads), don't add new ones")


@pytest.fixture(autouse=True)
def no_internet(request):
    _attempts.clear()
    _allowed["internet"] = request.node.get_closest_marker("internet") is not None
    yield
    _allowed["internet"] = False
    if _attempts:
        pytest.fail("The test tried to reach the Internet: " + ", ".join(_attempts), pytrace=False)
