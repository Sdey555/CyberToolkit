import ssl
import socket
import re
from ipaddress import ip_address
from urllib.parse import urlparse
from cryptography import x509
from datetime import datetime, timezone
import time
from .models import SSLResult
from .exceptions import ( InvalidHostnameError,
                         InvalidPort,
                         NoHostnameError,
                         InvalidSchemeError,
                         ConnectionError)

DOMAIN_PATTERN = re.compile(
            "^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
            )

class SSLInspection:
    def __init__(self,target: str):
        self.target=target

    def _validate_hostname(self, hostname: str) -> str:
        hostname = hostname.strip().lower()
        if not DOMAIN_PATTERN.fullmatch(hostname):
            raise InvalidHostnameError("Invalid hostname!")
    
        return hostname
        
    def _normalize_target(self) -> tuple[str, int]:
        self.target = self.target.strip()

        if "://" not in self.target:
            self.target = f"https://{self.target}"

        parsed = urlparse(self.target)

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
        port = parsed.port or 443
        
        return hostname, port

    def _connect(self,hostname:str,port:int) -> ssl.SSLSocket:
        context = ssl.create_default_context()

        try:
            sock = socket.create_connection((hostname, port))
            return context.wrap_socket(sock, server_hostname=hostname)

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
        issued_on = cert.not_valid_before_utc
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

        return SSLResult(
            hostname=hostname,
            subject=cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value,
            issuer=cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value,
            issued_on=cert.not_valid_before_utc.strftime("%Y-%m-%d"),
            expires_on=cert.not_valid_after_utc.strftime("%Y-%m-%d"),
            days_remaining=remaining,
            serial_no=format(cert.serial_number,"X"),
            version=cert.version.value + 1,
            signature_algorithm=cert.signature_algorithm_oid._name,
            public_key_algorithm=cert.public_key_algorithm_oid._name,
            san=san,
            inspection_time=0.0
        )


    def inspect(self) -> SSLResult:
        start = time.perf_counter()

        hostname, port = self._normalize_target()

        ssl_sock = self._connect(hostname, port)

        try:
            certificate = self._retrieve_cert(ssl_sock)

            result = self._parse_cert(certificate, hostname)
        finally:
            ssl_sock.close()
        
        result.inspection_time = time.perf_counter() - start

        return result