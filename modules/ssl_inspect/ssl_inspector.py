import math
import ssl
import socket
import re
from ipaddress import ip_address
from urllib.parse import urlparse
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from datetime import datetime, timezone
import time
from .models import SSLResult
from .exceptions import ( InvalidHostnameError,
                         InvalidPort,
                         NoHostnameError,
                         InvalidSchemeError,
                         ConnectionError, SslInspectionError)

DOMAIN_PATTERN = re.compile(
            r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
            )

class SSLInspection:
    def __init__(self, target: str, timeout: float = 5.0):
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
            raise SslInspectionError("Timeout must be positive and finite.")
        self.target = target
        self.timeout = timeout

    def _validate_hostname(self, hostname: str) -> str:
        hostname = hostname.strip().lower()
        if not DOMAIN_PATTERN.fullmatch(hostname):
            raise InvalidHostnameError("Invalid hostname!")

        return hostname

    def _normalize_target(self) -> tuple[str, int]:
        if not isinstance(self.target, str) or not self.target.strip():
            raise NoHostnameError("Hostname is required!")
        self.target = self.target.strip()
        if any(c.isspace() for c in self.target):
            raise InvalidHostnameError("Whitespace is not allowed in the URL.")

        if "://" not in self.target:
            self.target = f"https://{self.target}"

        try:
            parsed = urlparse(self.target)
        except ValueError as exc:
            raise InvalidHostnameError("Invalid target URL.") from exc
        if parsed.username is not None or parsed.password is not None:
            raise InvalidHostnameError("URL credentials are not allowed.")

        if parsed.scheme.lower() != "https":
            raise InvalidSchemeError(parsed.scheme)

        if not parsed.hostname:
            raise NoHostnameError("Hostname is required!")
        try:
            ip_address(parsed.hostname)
        except ValueError:
            pass
        else:
            raise InvalidHostnameError("IP addresses are not allowed")

        hostname = self._validate_hostname(parsed.hostname.lower())

        try:
            port = parsed.port
        except ValueError as exc:
            raise InvalidPort("Invalid port number.") from exc
        if port == 0:
            raise InvalidPort("Invalid port number.")
        port = 443 if port is None else port

        return hostname, port

    def _connect(self,hostname:str,port:int) -> ssl.SSLSocket:
        context = ssl.create_default_context()

        try:
            sock = socket.create_connection((hostname, port), timeout=self.timeout)
            try:
                return context.wrap_socket(sock, server_hostname=hostname)
            except BaseException:
                sock.close()
                raise

        except (socket.timeout, TimeoutError) as exc:
            raise ConnectionError(
                f"Connection to {hostname}:{port} timed out."
            ) from exc

        except OSError as exc:
            raise ConnectionError(
                f"Could not connect to {hostname}:{port}."
            ) from exc

    def _retrieve_cert(self, ssl_sock:ssl.SSLSocket) -> bytes:
        return ssl_sock.getpeercert(binary_form=True)

    def _parse_cert(self, certificate:bytes, hostname:str) -> SSLResult:
        cert = x509.load_der_x509_certificate(certificate)
        expire_on = cert.not_valid_after_utc
        remaining = (expire_on - datetime.now(timezone.utc)).days

        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(
                x509.DNSName
            )
        except x509.ExtensionNotFound:
            san=[]

        def common_name(name):
            attributes = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            return attributes[0].value if attributes else name.rfc4514_string() or None

        def algorithm_name(oid):
            return getattr(oid, "_name", None) or oid.dotted_string

        return SSLResult(
            hostname=hostname,
            subject=common_name(cert.subject),
            issuer=common_name(cert.issuer),
            issued_on=cert.not_valid_before_utc.strftime("%Y-%m-%d"),
            expires_on=cert.not_valid_after_utc.strftime("%Y-%m-%d"),
            days_remaining=remaining,
            serial_no=format(cert.serial_number,"X"),
            version=cert.version.value + 1,
            signature_algorithm=algorithm_name(cert.signature_algorithm_oid),
            public_key_algorithm=algorithm_name(cert.public_key_algorithm_oid),
            san=san,
            inspection_time=0.0
        )


    def inspect(self) -> SSLResult:
        start = time.perf_counter()

        hostname, port = self._normalize_target()

        ssl_sock = self._connect(hostname, port)

        try:
            certificate = self._retrieve_cert(ssl_sock)

            if not certificate:
                raise SslInspectionError("No certificate returned by server.")
            result = self._parse_cert(certificate, hostname)
        except (ValueError, UnsupportedAlgorithm, OSError) as exc:
            raise SslInspectionError(f"Certificate inspection failed: {exc}") from exc
        finally:
            ssl_sock.close()

        result.inspection_time = time.perf_counter() - start

        return result
