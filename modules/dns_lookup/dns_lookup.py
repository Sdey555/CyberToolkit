import ipaddress

from dns import resolver, reversename
from dns.exception import DNSException

from .models import DNSResult
from .exceptions import DNSResolverError, DomainNotFoundError


class DNSLookup:
    def __init__(self, hostname: str):
        if not isinstance(hostname, str) or not hostname.strip():
            raise DNSResolverError("Hostname or IP cannot be empty.")
        self.hostname = hostname.strip()

    def _resolve(self, name, record_type: str, *, allow_nxdomain: bool = False) -> list[str]:
        try:
            return [str(answer) for answer in resolver.resolve(name, record_type)]
        except resolver.NXDOMAIN as exc:
            if allow_nxdomain:
                return []
            raise DomainNotFoundError(self.hostname) from exc
        except resolver.NoAnswer:
            return []
        except resolver.LifetimeTimeout as exc:
            raise DNSResolverError("DNS query timed out!") from exc
        except resolver.NoNameservers as exc:
            raise DNSResolverError("No DNS nameservers available!") from exc
        except (DNSException, ValueError, UnicodeError) as exc:
            raise DNSResolverError(f"DNS query failed: {exc}") from exc

    def resolve_record(self, record_type: str) -> list[str]:
        return self._resolve(self.hostname, record_type)

    def lookup_a(self) -> list[str]:
        return self.resolve_record("A")

    def lookup_aaaa(self) -> list[str]:
        return self.resolve_record("AAAA")

    def lookup_mx(self) -> list[str]:
        return self.resolve_record("MX")

    def lookup_ns(self) -> list[str]:
        return self.resolve_record("NS")

    def lookup_cname(self) -> list[str]:
        return self.resolve_record("CNAME")

    def lookup_ptr(self, ip: str) -> list[str]:
        try:
            name = reversename.from_address(ip)
        except (DNSException, TypeError, ValueError) as exc:
            raise DNSResolverError(f"Invalid IP address: {ip}") from exc
        return self._resolve(name, "PTR", allow_nxdomain=True)

    def lookup(self) -> DNSResult:
        result = DNSResult(hostname=self.hostname)
        try:
            ipaddress.ip_address(self.hostname)
        except ValueError:
            pass
        else:
            result.ptr_records = self.lookup_ptr(self.hostname)
            return result
        result.a_records = self.lookup_a()
        result.aaaa_records = self.lookup_aaaa()
        result.mx_records = self.lookup_mx()
        result.ns_records = self.lookup_ns()
        result.cname_records = self.lookup_cname()
        for address in result.a_records:
            result.ptr_records.extend(self.lookup_ptr(address))
        return result
