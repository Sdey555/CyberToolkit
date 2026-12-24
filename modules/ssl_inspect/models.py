from dataclasses import dataclass

@dataclass(slots=True)
class SSLResult:
    hostname: str | None
    subject: str | None
    issuer: str | None
    issued_on: str | None
    expires_on: str | None
    days_remaining: int | None
    serial_no: str | None
    version: int | None
    signature_algorithm: str | None
    public_key_algorithm: str | None
    san: list[str]
    inspection_time: float
