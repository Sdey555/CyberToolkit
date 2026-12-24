import platform
import subprocess
import socket
import math
import os
import re
import ipaddress

from time import perf_counter

from .models import (
    ProbeInfo,
    HopInfo,
    TracerouteResult
)

from .exceptions import (
    TracerouteError,
    TracerouteResolutionError,
    TracerouteExecutionError,
    TracerouteTimeoutError
)


class Traceroute:

    def __init__(
        self,
        max_hops: int = 30,
        timeout: float = 1.0
    ):
        if type(max_hops) is not int or not 1 <= max_hops <= 64:
            raise TracerouteError(
                "Maximum hops must be 1-64."
            )

        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or not 0 < timeout <= 10:
            raise TracerouteError("Invalid timeout.")

        self.max_hops = max_hops
        self.timeout = timeout

    def resolve_target(self, target: str) -> str:

        if not isinstance(target, str) or not target.strip():
            raise TracerouteResolutionError(
                "Target cannot be empty."
            )

        try:
            return socket.gethostbyname(target.strip())

        except (OSError, UnicodeError) as e:
            raise TracerouteResolutionError(str(e)) from e

    def build_command(self, ip: str) -> list[str]:

        system = platform.system()

        if system == "Windows":
            return [
                "tracert",
                "-d",
                "-h", str(self.max_hops),
                "-w", str(math.ceil(self.timeout * 1000)),
                ip
            ]

        elif system == "Linux":
            return [
                "traceroute",
                "-n",
                "-m", str(self.max_hops),
                "-w", str(self.timeout),
                "-q", "3",
                ip
            ]

        raise TracerouteExecutionError(
            "Unsupported operating system."
        )

    def execute(self, target: str) -> tuple[str, str]:

        ip = self.resolve_target(target)
        command = self.build_command(ip)

        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                errors="replace",
                shell=False,
                env={**os.environ, "LC_ALL": "C"},
                timeout=self.max_hops * 3 * self.timeout + 15
            )

            if result.returncode != 0:
                raise TracerouteExecutionError(
                    result.stderr.strip()
                    or result.stdout.strip()
                    or "Traceroute execution failed."
                )

            return ip, result.stdout

        except subprocess.TimeoutExpired as e:
            raise TracerouteTimeoutError(
                "Traceroute execution timed out."
            ) from e

        except OSError as e:
            raise TracerouteExecutionError(str(e)) from e

    def parse_windows(self, output: str) -> list[HopInfo]:

        hops = []

        for line in output.splitlines():

            match = re.match(r"^\s*(\d+)\s+(.+)$", line)

            if not match:
                continue

            hop_number = int(match.group(1))
            data = match.group(2)

            ip_match = re.search(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                data
            )

            ip = ip_match.group() if ip_match else None

            tokens = re.findall(
                r"\*|<?\s*\d+(?:\.\d+)?\s*ms",
                data
            )

            probes = []

            for token in tokens:

                if token == "*":
                    probes.append(ProbeInfo(None, None))

                else:
                    latency = float(
                        re.search(r"\d+(?:\.\d+)?", token).group()
                    )

                    if "<" in token:
                        latency = 0.5

                    annotation = "unreachable" if "unreachable" in data.lower() else None
                    probes.append(ProbeInfo(ip, latency, annotation))

            if probes:
                hops.append(
                    HopInfo(hop_number, probes)
                )

        return hops

    def parse_linux(self, output: str) -> list[HopInfo]:

        hops = []

        for line in output.splitlines():

            match = re.match(r"^\s*(\d+)\s+(.+)$", line)

            if not match:
                continue

            hop_number = int(match.group(1))
            tokens = match.group(2).split()

            probes = []
            current_ip = None

            for index, token in enumerate(tokens):

                if token == "*":
                    probes.append(ProbeInfo(None, None))
                    continue
                if token.startswith("!") and probes:
                    probes[-1].annotation = token
                    continue

                try:
                    current_ip = str(ipaddress.IPv4Address(token))
                    continue
                except ValueError:
                    pass

                if (re.fullmatch(r"\d+(?:\.\d+)?", token)
                        and index + 1 < len(tokens) and tokens[index + 1] == "ms"):
                    probes.append(
                        ProbeInfo(current_ip, float(token))
                    )

            if probes:
                hops.append(
                    HopInfo(hop_number, probes)
                )

        return hops

    def analyze(self, target: str) -> TracerouteResult:

        start = perf_counter()

        ip, output = self.execute(target)

        system = platform.system()

        if system == "Windows":
            hops = self.parse_windows(output)

        elif system == "Linux":
            hops = self.parse_linux(output)

        else:
            raise TracerouteExecutionError(
                "Unsupported operating system."
            )

        if not hops:
            raise TracerouteExecutionError(
                "Unable to parse traceroute output."
            )

        reached = any(
            probe.ip_address == ip
            and probe.latency is not None
            and probe.annotation is None
            for hop in hops
            for probe in hop.probes
        )

        return TracerouteResult(
            target=target,
            resolved_ip=ip,
            hops=hops,
            reached_destination=reached,
            total_time=perf_counter() - start,
            raw_output=output
        )
