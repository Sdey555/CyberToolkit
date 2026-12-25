from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ReconConfig:
    dns: bool = True
    whois: bool = True
    ssl: bool = True
    http: bool = True
    port_scan: bool = False
    ping: bool = False
    traceroute: bool = False

    @classmethod
    def quick(cls) -> "ReconConfig":
        return cls()

    @classmethod
    def full(cls) -> "ReconConfig":
        return cls(
            port_scan=True,
            ping=True,
            traceroute=True
        )


@dataclass
class ReconTaskResult:
    module: str
    success: bool
    result: Any
    error: str | None
    total_time: float


@dataclass
class ReconResult:
    target: str
    hostname: str
    resolved_ip: str | None
    tasks: list[ReconTaskResult]
    total_tasks: int
    successful_tasks: int
    failed_tasks: int
    total_time: float