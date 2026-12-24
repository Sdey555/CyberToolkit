from dataclasses import dataclass


@dataclass
class PingResult:
    target: str
    resolved_ip: str
    reachable: bool
    packets_sent: int
    packets_received: int
    packet_loss: float
    min_latency: float | None
    avg_latency: float | None
    max_latency: float | None
    raw_output: str
