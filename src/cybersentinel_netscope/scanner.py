"""Bounded TCP connect scanner."""

import errno
import math
import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from time import perf_counter

from cybersentinel_netscope.models import ScanResult
from cybersentinel_netscope.services import service_name

_MAX_WORKERS = 128
_MAX_TIMEOUT = 5.0
_MAX_CHECKS = 8192


class ScannerError(ValueError):
    """Raised when scanner resource limits are invalid or exceeded."""


class TCPScanner:
    """Perform ordinary TCP connect checks with bounded concurrency."""

    def __init__(
        self,
        timeout: float = 1.0,
        workers: int = 32,
        socket_factory: Callable = socket.socket,
    ) -> None:
        if not math.isfinite(timeout) or not 0.1 <= timeout <= _MAX_TIMEOUT:
            raise ScannerError("Timeout must be between 0.1 and 5 seconds.")
        if not isinstance(workers, int) or isinstance(workers, bool):
            raise ScannerError("Worker count must be an integer.")
        if not 1 <= workers <= _MAX_WORKERS:
            raise ScannerError(f"Worker count must be between 1 and {_MAX_WORKERS}.")
        self.timeout = timeout
        self.workers = workers
        self.socket_factory = socket_factory

    def _scan_one(self, host: str, port: int) -> ScanResult:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        connection = None
        started = perf_counter()
        try:
            connection = self.socket_factory(family, socket.SOCK_STREAM)
            connection.settimeout(self.timeout)
            address = (host, port, 0, 0) if family == socket.AF_INET6 else (host, port)
            code = connection.connect_ex(address)
            latency = round((perf_counter() - started) * 1000, 3)
            if code == 0:
                return ScanResult(
                    host, port, "open",
                    service_name=service_name(port), latency_ms=latency
                )
            if code == errno.ECONNREFUSED:
                state = "closed"
            elif code in {
                errno.ETIMEDOUT,
                errno.EHOSTUNREACH,
                errno.ENETUNREACH,
                errno.EACCES,
                errno.EPERM,
            }:
                state = "filtered"
            else:
                state = "error"
            return ScanResult(
                host, port, state, service_name=service_name(port),
                latency_ms=latency, error=f"connect_ex={code}"
            )
        except TimeoutError:
            latency = round((perf_counter() - started) * 1000, 3)
            return ScanResult(
                host, port, "filtered", service_name=service_name(port),
                latency_ms=latency, error="timeout"
            )
        except OSError as exc:
            latency = round((perf_counter() - started) * 1000, 3)
            state = "closed" if exc.errno == errno.ECONNREFUSED else "filtered"
            return ScanResult(
                host, port, state, service_name=service_name(port),
                latency_ms=latency, error=str(exc)
            )
        finally:
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass

    def scan(self, hosts: list[str], ports: list[int]) -> list[ScanResult]:
        """Scan the host/port Cartesian product without exceeding resource limits."""
        checks = len(hosts) * len(ports)
        if not hosts or not ports:
            raise ScannerError("At least one host and one port are required.")
        if checks > _MAX_CHECKS:
            raise ScannerError(f"Scan exceeds the maximum of {_MAX_CHECKS} TCP checks.")

        results: list[ScanResult] = []
        with ThreadPoolExecutor(max_workers=self.workers) as executor:
            futures = [
                executor.submit(self._scan_one, host, port)
                for host in hosts
                for port in ports
            ]
            for future in as_completed(futures):
                results.append(future.result())
        return sorted(results, key=lambda item: (item.host, item.port))
