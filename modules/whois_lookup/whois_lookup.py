from .models import WHOISResult
from .exceptions import WhoIsServerError, InvalidDomainError, DomainNotFound, WhoIsLookUpError
from whois.exceptions import WhoisError
from collections.abc import Mapping
import re
import whois
from datetime import datetime
import time

DOMAIN_PATTERN = re.compile(
            r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
            )

class WhoIsLookup:
    def __init__(self, domain: str):
        self.domain = domain

    def _validate_domain(self, domain: str) -> str:
        if not isinstance(domain, str):
            raise InvalidDomainError("Domain must be a string.")
        domain = domain.strip().lower()
        if not DOMAIN_PATTERN.fullmatch(domain):
            raise InvalidDomainError(
                f"{domain} is not valid domain name"
            )

        return domain

    def _query(self, domain) -> object:
        try:
            return whois.whois(domain)
        except WhoisError as e:
            raise DomainNotFound(
                f"WHOIS lookup is unavailable for {domain}"
                f" (the library may not support this TLD)."
            ) from e
        except OSError as e:
            raise WhoIsServerError(f"Could not connect to the WHOIS server: {e}") from e
        except Exception as e:
            raise WhoIsServerError(f"WHOIS query failed: {e}") from e

    @staticmethod
    def _normalize_date(value) -> str | None:
        if isinstance(value, (list, tuple)):
            value = next((item for item in value if item), None)
        if isinstance(value, datetime):
            return value.strftime("%Y-%m-%d")
        return str(value) if value else None

    @staticmethod
    def _normalize_list(value) -> list[str]:
        if value is None:
            return []
        values = value if isinstance(value, (list, tuple, set)) else [value]
        return [str(item) for item in values if item]

    def _normalize_single(self, value) -> str | None:
        return next(iter(self._normalize_list(value)), None)

    def _parse(self, raw_info, timetaken: float) -> WHOISResult:
        if not raw_info:
            raise DomainNotFound(f"No WHOIS data returned for {self.domain}.")
        def field(name):
            if isinstance(raw_info, Mapping):
                return raw_info.get(name)
            return getattr(raw_info, name, None)

        domain = self._normalize_single(field("domain_name"))
        return WHOISResult(
            domain=(domain or self.domain).lower(),
            registrar=self._normalize_single(field("registrar")),
            registrar_url=self._normalize_single(field("registrar_url")),
            whois_server=self._normalize_single(field("whois_server")),
            creation_date=self._normalize_date(field("creation_date")),
            expiration_date=self._normalize_date(field("expiration_date")),
            updated_date=self._normalize_date(field("updated_date")),
            status=self._normalize_list(field("status")),
            nameservers=self._normalize_list(field("name_servers")),
            country=self._normalize_single(field("country")),
            emails=self._normalize_list(field("emails")),
            dnssec=self._normalize_single(field("dnssec")),
            organization=self._normalize_single(field("org")),
            timetaken=timetaken,
        )

    def lookup(self) -> WHOISResult:
        start = time.perf_counter()
        self.domain = self._validate_domain(self.domain)
        raw = self._query(self.domain)
        end = time.perf_counter()

        timetaken = end - start

        return self._parse(raw,timetaken)
