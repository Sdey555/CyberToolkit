import socket
import time

from .models import PortInfo


class BannerGrabber:
    def __init__(self, hostname: str, timeout: float):
        self.hostname = hostname
        self.timeout = timeout

    def grab_banner(self, ip: str, port_info: PortInfo) -> str | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect((ip, port_info.port))
                if port_info.service == "http":
                    return self.grab_http_banner(sock)
                return sock.recv(1024).decode(errors="replace").strip() or None
        except OSError:
            return None

    def grab_http_banner(self, sock: socket.socket) -> str | None:
        request = f"GET / HTTP/1.1\r\nHost: {self.hostname}\r\nConnection: close\r\n\r\n"
        sock.sendall(request.encode("utf-8"))
        data = bytearray()
        deadline = time.monotonic() + self.timeout
        # Bound both size and receive duration; never inspect the response body.
        while b"\r\n\r\n" not in data and len(data) < 16384:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            sock.settimeout(remaining)
            chunk = sock.recv(min(1024, 16384 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        header = bytes(data).split(b"\r\n\r\n", 1)[0]
        for line in header.decode(errors="replace").split("\r\n")[1:]:
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip() or None
        return None
