import math
import socket
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import exceptions, models
from .banner import BannerGrabber
from .services import COMMON_PORTS


class PortScanner:
    def __init__(self, hostname: str, timeout: float = 1, max_workers: int = 100):
        if not isinstance(hostname, str) or not hostname.strip():
            raise exceptions.PortScannerError("Hostname cannot be empty.")
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
            raise exceptions.PortScannerError("Timeout must be a positive finite number.")
        if type(max_workers) is not int or max_workers < 1:
            raise exceptions.PortScannerError("Worker count must be a positive integer.")
        self.hostname = hostname.strip()
        self.timeout = timeout
        self.max_workers = max_workers
        self.reset()

    def resolve_hostname(self) -> str:
        try:
            return socket.gethostbyname(self.hostname)
        except (OSError, UnicodeError) as exc:
            raise exceptions.HostResolutionError(self.hostname) from exc

    def reset(self) -> None:
        # New objects keep previously returned results intact.
        self.open_ports: list[models.PortInfo] = []
        self.scan_stats = models.ScanStats(self.hostname, None, 0, 0, 0.0)

    @staticmethod
    def _validate_port(port: int) -> None:
        if type(port) is not int or not 1 <= port <= 65535:
            raise exceptions.OutOfBoundPortNumber()

    def scan_port(self, ip: str, port: int) -> models.PortInfo | None:
        self._validate_port(port)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                start = time.perf_counter()
                result = sock.connect_ex((ip, port))
                latency = time.perf_counter() - start
        except OSError as exc:
            raise exceptions.PortScannerError(f"TCP connection check failed: {exc}") from exc
        if result == 0:
            return models.PortInfo(port, COMMON_PORTS.get(port, "unknown"), "OPEN", latency=latency)
        return None

    def scan_ports(self, ip: str, ports: Iterable[int]) -> list[models.PortInfo]:
        ports = list(ports)
        for port in ports:
            self._validate_port(port)
        self.reset()
        self.scan_stats.resolved_ip = ip
        self.scan_stats.port_count = len(ports)
        start = time.perf_counter()

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(self.scan_port, ip, port) for port in ports]
            for future in as_completed(futures):
                port_info = future.result()
                if port_info is not None:
                    self.open_ports.append(port_info)

        # Banner collection is best-effort and remains separate from TCP checks.
        grabber = BannerGrabber(self.hostname, self.timeout)
        for port_info in self.open_ports:
            port_info.banner = grabber.grab_banner(ip, port_info)
        self.open_ports.sort(key=lambda info: info.port)
        self.scan_stats.open_port_count = len(self.open_ports)
        self.scan_stats.total_time = time.perf_counter() - start
        return self.open_ports

    def scan_range(self, target_ip: str, start_port: int, end_port: int) -> list[models.PortInfo]:
        self._validate_port(start_port)
        self._validate_port(end_port)
        if start_port > end_port:
            raise exceptions.ErrorPortOrdering(start_port, end_port)
        return self.scan_ports(target_ip, range(start_port, end_port + 1))

    def scan(self, start_port: int | None, end_port: int | None, option: int) -> models.ScanResult:
        if option == 1:
            self._validate_port(start_port)
            self._validate_port(end_port)
            if start_port > end_port:
                raise exceptions.ErrorPortOrdering(start_port, end_port)
            result = self.scan_range(self.resolve_hostname(), start_port, end_port)
        elif option == 2:
            result = self.scan_ports(self.resolve_hostname(), COMMON_PORTS.keys())
        else:
            raise exceptions.InvalidOption()
        return models.ScanResult(result, self.scan_stats)
