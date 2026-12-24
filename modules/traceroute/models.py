from dataclasses import dataclass


@dataclass
class ProbeInfo:
    ip_address: str | None
    latency: float | None
    annotation: str | None = None


@dataclass
class HopInfo:
    hop: int
    probes: list[ProbeInfo]


@dataclass
class TracerouteResult:
    target: str
    resolved_ip: str
    hops: list[HopInfo]
    reached_destination: bool
    total_time: float
    raw_output: str
