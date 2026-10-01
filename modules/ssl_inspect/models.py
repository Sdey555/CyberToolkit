from dataclasses import dataclass
from datetime import datetime

@dataclass(slots=True)
class SSLResult:
    hostname: str | None
    subject: tuple[str] | None
    issuer: str | None
    issued_on: datetime | None
    expires_on: datetime | None
    days_remaining: int | None
    serial_no: str | None
    version: int | None
    signature_algorithm: str | None
    public_key_algorithm: str | None
    san: list[str]
    inspection_time: float