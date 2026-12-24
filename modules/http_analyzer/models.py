from dataclasses import dataclass

@dataclass
class SecurityHeaderInfo:
    name: str
    present: bool
    value: str | None
    status: str
    description: str


@dataclass
class CookieInfo:
    name: str
    secure: bool
    http_only: bool
    same_site: str | None


@dataclass
class RedirectInfo:
    url: str
    status_code: int
    location: str | None

@dataclass
class HTTPResult:
    target: str
    final_url: str
    status_code: int
    reason: str
    headers: dict[str, str]
    response_time: float
    redirect_count: int
    security_headers: list[SecurityHeaderInfo]
    cookies: list[CookieInfo]
    redirects: list[RedirectInfo]
