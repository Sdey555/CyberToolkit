import platform
import subprocess
import socket
import math
import re
import os

from .models import PingResult

from .exceptions import (
    PingError,
    PingResolutionError,
    PingExecutionError,
    PingTimeoutError
)


class Ping:

    def __init__(
        self,
        count: int = 4,
        timeout: float = 2.0
    ):
        if type(count) is not int or not 1 <= count <= 20:
            raise PingError("Packet count must be 1-20.")

        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or not 0 < timeout <= 10:
            raise PingError("Timeout must be within 0-10 seconds.")

        self.count = count
        self.timeout = timeout

    def resolve_target(self, target: str) -> str:
        if not isinstance(target, str) or not target.strip():
            raise PingResolutionError("Target cannot be empty.")
        try:
            return socket.gethostbyname(target.strip())

        except (OSError, UnicodeError) as e:
            raise PingResolutionError(str(e)) from e

    def build_command(self, ip: str) -> list[str]:

        system = platform.system()

        if system == "Windows":
            return [
                "ping",
                "-n", str(self.count),
                "-w", str(max(1, math.ceil(self.timeout * 1000))),
                ip
            ]

        elif system == "Linux":
            return [
                "ping",
                "-n",
                "-c", str(self.count),
                "-W", str(self.timeout),
                ip
            ]

        raise PingExecutionError("Unsupported operating system.")

    def execute(self, target: str) -> tuple[str, str]:

        if not isinstance(target, str) or not target.strip():
            raise PingResolutionError("Target cannot be empty.")

        ip = self.resolve_target(target)
        command = self.build_command(ip)

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.count * (self.timeout + 1) + 5,
                shell=False,
                env={**os.environ, "LC_ALL": "C"}
            )

            if platform.system() == "Linux" and result.returncode not in (0, 1):
                raise PingExecutionError(result.stderr.strip() or "Ping execution failed.")
            return ip, result.stdout + result.stderr

        except subprocess.TimeoutExpired as e:
            raise PingTimeoutError("Ping execution timed out.") from e

        except OSError as e:
            raise PingExecutionError(str(e)) from e

    def parse_windows(self, output: str) -> tuple[int, int, float, float | None, float | None, float | None]:

        packets = re.search(
            r"Sent\s*=\s*(\d+),\s*"
            r"Received\s*=\s*(\d+),\s*"
            r"Lost\s*=\s*(\d+)\s*"
            r"\(([\d.]+)% loss\)",
            output
        )

        latency = re.search(
            r"Minimum\s*=\s*(\d+)ms,\s*"
            r"Maximum\s*=\s*(\d+)ms,\s*"
            r"Average\s*=\s*(\d+)ms",
            output
        )

        if not packets:
            raise PingExecutionError(
                "Unable to parse packet statistics."
            )

        sent = int(packets.group(1))
        received = int(packets.group(2))
        loss = float(packets.group(4))
        # Windows may count ICMP unreachable messages as received packets.
        if re.search(r"unreachable", output, re.IGNORECASE):
            received = len(re.findall(r"^.*\bTTL=\d+", output, re.MULTILINE | re.IGNORECASE))
            loss = 100 * (sent - received) / sent if sent else 0.0

        min_latency = avg_latency = max_latency = None

        if latency:
            min_latency = float(latency.group(1))
            max_latency = float(latency.group(2))
            avg_latency = float(latency.group(3))

        return (
            sent, received, loss,
            min_latency, avg_latency, max_latency
        )

    def parse_linux(self, output: str) -> tuple[int, int, float, float | None, float | None, float | None]:

        packets = re.search(
            r"(\d+) packets transmitted,\s*"
            r"(\d+) received,.*?"
            r"([\d.]+)% packet loss",
            output
        )

        latency = re.search(
            r"min/avg/max/mdev\s*=\s*"
            r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)",
            output
        )

        if not packets:
            raise PingExecutionError(
                "Unable to parse packet statistics."
            )

        sent = int(packets.group(1))
        received = int(packets.group(2))
        loss = float(packets.group(3))

        min_latency = avg_latency = max_latency = None

        if latency:
            min_latency = float(latency.group(1))
            avg_latency = float(latency.group(2))
            max_latency = float(latency.group(3))

        return (
            sent, received, loss,
            min_latency, avg_latency, max_latency
        )

    def analyze(self, target: str) -> PingResult:

        ip, output = self.execute(target)

        system = platform.system()

        if system == "Windows":
            stats = self.parse_windows(output)

        elif system == "Linux":
            stats = self.parse_linux(output)

        else:
            raise PingExecutionError(
                "Unsupported operating system."
            )

        sent, received, loss, min_rtt, avg_rtt, max_rtt = stats

        return PingResult(
            target=target,
            resolved_ip=ip,
            reachable=received > 0 and avg_rtt is not None,
            packets_sent=sent,
            packets_received=received,
            packet_loss=loss,
            min_latency=min_rtt,
            avg_latency=avg_rtt,
            max_latency=max_rtt,
            raw_output=output
        )
