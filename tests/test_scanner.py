import errno
import socket

import pytest

from cybersentinel_netscope.scanner import ScannerError, TCPScanner


class FakeSocket:
    def __init__(self, code=0, error=None):
        self.code = code
        self.error = error
        self.closed = False
        self.timeout = None
        self.address = None

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect_ex(self, address):
        self.address = address
        if self.error:
            raise self.error
        return self.code

    def close(self):
        self.closed = True


def test_scan_open_port_and_close_socket():
    created = []

    def factory(family, kind):
        item = FakeSocket(code=0)
        created.append((family, kind, item))
        return item

    scanner = TCPScanner(socket_factory=factory)
    results = scanner.scan(["192.168.1.10"], [443])
    assert results[0].state == "open"
    assert results[0].host == "192.168.1.10"
    assert results[0].port == 443
    assert results[0].service_name == "https"
    assert created[0][2].closed
    assert created[0][2].timeout == 1.0


def test_scan_classifies_refused_connection_as_closed():
    scanner = TCPScanner(socket_factory=lambda *_args: FakeSocket(errno.ECONNREFUSED))
    assert scanner.scan(["127.0.0.1"], [22])[0].state == "closed"


def test_scan_classifies_timeout_as_filtered():
    scanner = TCPScanner(socket_factory=lambda *_args: FakeSocket(error=TimeoutError()))
    result = scanner.scan(["127.0.0.1"], [22])[0]
    assert result.state == "filtered"
    assert result.error == "timeout"


def test_scan_uses_ipv6_socket_family():
    families = []

    def factory(family, _kind):
        families.append(family)
        return FakeSocket()

    TCPScanner(socket_factory=factory).scan(["::1"], [443])
    assert families == [socket.AF_INET6]


def test_scan_results_are_sorted():
    scanner = TCPScanner(socket_factory=lambda *_args: FakeSocket())
    results = scanner.scan(["192.168.1.2", "192.168.1.1"], [443, 80])
    assert [(item.host, item.port) for item in results] == [
        ("192.168.1.1", 80),
        ("192.168.1.1", 443),
        ("192.168.1.2", 80),
        ("192.168.1.2", 443),
    ]


@pytest.mark.parametrize("timeout", [0, 0.01, 5.1, float("inf"), float("nan")])
def test_reject_invalid_timeout(timeout):
    with pytest.raises(ScannerError):
        TCPScanner(timeout=timeout)


@pytest.mark.parametrize("workers", [0, -1, 129, 1.5, True])
def test_reject_invalid_worker_count(workers):
    with pytest.raises(ScannerError):
        TCPScanner(workers=workers)


def test_reject_scan_above_check_limit():
    scanner = TCPScanner(socket_factory=lambda *_args: FakeSocket())
    with pytest.raises(ScannerError, match="8192"):
        scanner.scan(["192.168.1.1"] * 65, list(range(1, 130)))


def test_reject_empty_scan_inputs():
    scanner = TCPScanner()
    with pytest.raises(ScannerError):
        scanner.scan([], [80])
    with pytest.raises(ScannerError):
        scanner.scan(["127.0.0.1"], [])



def test_scan_classifies_network_timeout_errno_as_filtered():
    scanner = TCPScanner(socket_factory=lambda *_args: FakeSocket(errno.ETIMEDOUT))
    assert scanner.scan(["127.0.0.1"], [80])[0].state == "filtered"


def test_scan_classifies_unexpected_connect_code_as_error():
    scanner = TCPScanner(socket_factory=lambda *_args: FakeSocket(errno.EIO))
    result = scanner.scan(["127.0.0.1"], [80])[0]
    assert result.state == "error"
    assert result.error == f"connect_ex={errno.EIO}"


def test_scan_handles_socket_creation_error():
    def fail_factory(*_args):
        raise OSError("socket unavailable")

    scanner = TCPScanner(socket_factory=fail_factory)
    result = scanner.scan(["127.0.0.1"], [80])[0]
    assert result.state == "filtered"
    assert result.error == "socket unavailable"


def test_scan_classifies_oserror_from_connect():
    scanner = TCPScanner(
        socket_factory=lambda *_args: FakeSocket(
            error=OSError(errno.ECONNREFUSED, "connection refused")
        )
    )
    assert scanner.scan(["127.0.0.1"], [80])[0].state == "closed"


def test_socket_close_error_does_not_mask_scan_result():
    class CloseErrorSocket(FakeSocket):
        def close(self):
            raise OSError("close failed")

    scanner = TCPScanner(socket_factory=lambda *_args: CloseErrorSocket())
    assert scanner.scan(["127.0.0.1"], [80])[0].state == "open"


def test_ipv6_connection_uses_four_element_socket_address():
    created = []

    def factory(family, _kind):
        item = FakeSocket()
        created.append((family, item))
        return item

    TCPScanner(socket_factory=factory).scan(["2001:db8::1"], [443])
    family, connection = created[0]
    assert family == socket.AF_INET6
    assert connection.address == ("2001:db8::1", 443, 0, 0)
