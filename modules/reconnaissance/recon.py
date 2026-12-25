import socket

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import fields
from time import perf_counter
from typing import Callable, Any
from urllib.parse import urlsplit

from core.exceptions import CoreException

from modules.dns_lookup.dns_lookup import DNSLookup
from modules.whois_lookup.whois_lookup import WhoIsLookup
from modules.ssl_inspect.ssl_inspector import SSLInspection
from modules.http_analyzer.http_analyzer import HTTPAnalyzer
from modules.port_scanner.scanner import PortScanner
from modules.ping.ping import Ping
from modules.traceroute.traceroute import Traceroute

from .models import ReconConfig, ReconTaskResult, ReconResult
from .exceptions import ReconnaissanceValidationError


class Reconnaissance:

    MAX_WORKERS = 7

    def __init__(self, config: ReconConfig | None = None):

        self.config = (
            config if config is not None
            else ReconConfig.quick()
        )

        self.validate_config()

    def validate_config(self) -> None:

        if not isinstance(self.config, ReconConfig):
            raise ReconnaissanceValidationError(
                "Invalid reconnaissance configuration."
            )

        options = [
            getattr(self.config, field.name)
            for field in fields(self.config)
        ]

        if not all(isinstance(option, bool) for option in options):
            raise ReconnaissanceValidationError(
                "Module selection options must be boolean."
            )

        if not any(options):
            raise ReconnaissanceValidationError(
                "Select at least one reconnaissance module."
            )

    def normalize_target(self, target: str) -> tuple[str, str]:

        if not isinstance(target, str):
            raise ReconnaissanceValidationError(
                "Target must be a string."
            )

        target = target.strip()

        if not target:
            raise ReconnaissanceValidationError(
                "Target cannot be empty."
            )

        if any(char.isspace() for char in target):
            raise ReconnaissanceValidationError(
                "Target cannot contain whitespace."
            )

        url = target if "://" in target else f"https://{target}"

        try:
            parsed = urlsplit(url)

            hostname = parsed.hostname
            port = parsed.port

        except ValueError as e:
            raise ReconnaissanceValidationError(
                "Invalid target format."
            ) from e

        if parsed.scheme not in ("http", "https"):
            raise ReconnaissanceValidationError(
                "Only HTTP and HTTPS schemes are supported."
            )

        if not hostname:
            raise ReconnaissanceValidationError(
                "Invalid hostname."
            )

        if parsed.username is not None or parsed.password is not None:
            raise ReconnaissanceValidationError(
                "Target must not contain credentials."
            )

        if port is not None and not 1 <= port <= 65535:
            raise ReconnaissanceValidationError(
                "Invalid port number."
            )

        return hostname, url

    def resolve_hostname(self, hostname: str) -> str | None:

        try:
            return socket.gethostbyname(hostname)

        except socket.gaierror:
            return None

    def build_tasks(
        self,
        hostname: str,
        url: str
    ) -> dict[str, Callable[[], Any]]:

        tasks = {}

        if self.config.dns:
            tasks["DNS Lookup"] = (
                lambda: DNSLookup(hostname).lookup()
            )

        if self.config.whois:
            tasks["WHOIS Lookup"] = (
                lambda: WhoIsLookup(hostname).lookup()
            )

        if self.config.ssl:
            tasks["SSL Inspection"] = (
                lambda: SSLInspection(hostname).inspect()
            )

        if self.config.http:
            tasks["HTTP Header Analyzer"] = (
                lambda: HTTPAnalyzer().analyze(url)
            )

        if self.config.port_scan:
            tasks["Port Scanner"] = (
                lambda: PortScanner(hostname).scan(None, None, 2)
            )

        if self.config.ping:
            tasks["Ping Utility"] = (
                lambda: Ping().analyze(hostname)
            )

        if self.config.traceroute:
            tasks["Traceroute Utility"] = (
                lambda: Traceroute().analyze(hostname)
            )

        return tasks

    def execute_task(
        self,
        name: str,
        task: Callable[[], Any]
    ) -> ReconTaskResult:

        start = perf_counter()

        try:
            result = task()

            return ReconTaskResult(
                module=name,
                success=True,
                result=result,
                error=None,
                total_time=perf_counter() - start
            )

        except CoreException as e:

            return ReconTaskResult(
                module=name,
                success=False,
                result=None,
                error=str(e),
                total_time=perf_counter() - start
            )

    def analyze(self, target: str) -> ReconResult:

        start = perf_counter()

        hostname, url = self.normalize_target(target)

        resolved_ip = self.resolve_hostname(hostname)

        tasks = self.build_tasks(hostname, url)

        results = {}

        with ThreadPoolExecutor(
            max_workers=min(self.MAX_WORKERS, len(tasks))
        ) as executor:

            futures = {
                executor.submit(
                    self.execute_task,
                    name,
                    task
                ): name
                for name, task in tasks.items()
            }

            for future in as_completed(futures):

                name = futures[future]

                results[name] = future.result()

        ordered_results = [
            results[name]
            for name in tasks
        ]

        successful_tasks = sum(
            result.success
            for result in ordered_results
        )

        return ReconResult(
            target=target,
            hostname=hostname,
            resolved_ip=resolved_ip,
            tasks=ordered_results,
            total_tasks=len(ordered_results),
            successful_tasks=successful_tasks,
            failed_tasks=len(ordered_results) - successful_tasks,
            total_time=perf_counter() - start
        )