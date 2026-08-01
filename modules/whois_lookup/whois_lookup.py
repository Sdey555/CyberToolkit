from .models import WHOISResult
from .exceptions import WhoIsServerError, InvalidDomainError, DomainNotFound, WhoIsLookUpError
from whois.exceptions import WhoisError
import re
import whois
from datetime import datetime
import time

DOMAIN_PATTERN = re.compile(
            "^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
            )

class WhoIsLookup:
    def __init__(self, domain):
        self.domain = domain

    def _validate_domain(self, domain: str) -> str:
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

    def _normalize_date(self, date: datetime | list[datetime] | None) -> str|None:
        if not date: 
            return None
        if isinstance(date,list):
            date = date[0]
            if not date: 
                return None
        return date.strftime("%Y-%m-%d")
    
    def _normalize_single(self, value: str | list[str] | None) -> str|None:
        if not value:
            return None
        if isinstance(value,list):
            return value[0]
        return value
    
    def _normalize_list(self, value: str | list[str] | None) -> list[str]:
        if not value:
            return []
        if isinstance(value,list):
            return value
        return [value]

    def _parse(self,raw_info, timetaken) -> WHOISResult:
        return WHOISResult(
            domain=raw_info.domain_name.lower(),
            registrar=self._normalize_single(raw_info.registrar),
            registrar_url=self._normalize_single(raw_info.registrar_url),
            whois_server=self._normalize_single(raw_info.whois_server),

            creation_date=self._normalize_date(raw_info.creation_date),
            expiration_date=self._normalize_date(raw_info.expiration_date),
            updated_date=self._normalize_date(raw_info.updated_date),

            status=self._normalize_list(raw_info.status),
            nameservers=self._normalize_list(raw_info.name_servers),
            country=self._normalize_single(raw_info.country),
            emails=self._normalize_list(raw_info.emails),
            dnssec=self._normalize_single(raw_info.dnssec),
            organization=self._normalize_single(raw_info.org),
            timetaken=timetaken
        )

    def lookup(self) -> WHOISResult:
        start = time.perf_counter()
        self.domain = self._validate_domain(self.domain)
        raw = self._query(self.domain)
        end = time.perf_counter()

        timetaken = end - start

        return self._parse(raw,timetaken)
