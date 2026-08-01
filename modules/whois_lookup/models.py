from dataclasses import dataclass, field

@dataclass(slots=True)
class WHOISResult:
    domain: str
    registrar: str | None
    registrar_url: str | None
    whois_server: str | None
    creation_date: str | None
    expiration_date: str | None
    updated_date: str | None
    status: list[str] 
    nameservers: list[str]
    country: str | None
    emails: list[str]
    dnssec: str | None
    organization: str | None
    timetaken: float | None