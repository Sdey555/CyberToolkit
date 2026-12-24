import math
import requests
from urllib.parse import urlsplit

from .models import HTTPResult, CookieInfo, RedirectInfo
from .security_header import analyze_security_headers
from .exceptions import (
    HTTPAnalyzerError,
    InvalidURLError,
    HTTPConnectionError,
    HTTPTimeoutError,
    HTTPSSLError
)


class HTTPAnalyzer:

    def __init__(self, timeout: float = 5.0):
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
            raise HTTPAnalyzerError("Timeout must be positive and finite.")
        self.timeout = timeout

    def normalize_url(self, target: str) -> str:
        if not isinstance(target, str):
            raise InvalidURLError("Target must be a string.")
        target = target.strip()

        if not target:
            raise InvalidURLError("Target cannot be empty.")

        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in target):
            raise InvalidURLError("Whitespace or control characters in URL.")
        if "://" not in target:
            target = "https://" + target

        try:
            parsed = urlsplit(target)

            if parsed.scheme not in ("http", "https"):
                raise InvalidURLError("Unsupported URL scheme.")

            if parsed.username is not None or parsed.password is not None:
                raise InvalidURLError("URL credentials are not allowed.")
            if not parsed.hostname:
                raise InvalidURLError("Invalid hostname.")

            # Accessing port validates its format and range.
            port = parsed.port

            if port == 0:
                raise InvalidURLError("Invalid port number.")

        except ValueError as e:
            raise InvalidURLError(str(e)) from e

        return target

    def fetch_response(self, url: str) -> requests.Response:
        try:
            return requests.get(
                url,
                timeout=self.timeout,
                stream=True,
                allow_redirects=True
            )

        except requests.exceptions.SSLError as e:
            raise HTTPSSLError(str(e)) from e

        except requests.exceptions.Timeout as e:
            raise HTTPTimeoutError(str(e)) from e

        except requests.exceptions.ConnectionError as e:
            raise HTTPConnectionError(str(e)) from e

        except requests.exceptions.RequestException as e:
            raise HTTPAnalyzerError(str(e)) from e

    def analyze(self, target: str) -> HTTPResult:
        url = self.normalize_url(target)

        with self.fetch_response(url) as response:
            headers={
                key.lower(): value
                for key, value in response.headers.items()
                if key.lower() != "set-cookie"
            }
            return HTTPResult(
                target=target,
                final_url=response.url,
                status_code=response.status_code,
                reason=response.reason,
                headers=headers,
                response_time=response.elapsed.total_seconds() * 1000,
                redirect_count=len(response.history),
                security_headers=analyze_security_headers(headers),
                cookies=self.analyze_cookies(response),
                redirects=self.analyze_redirects(response)
            )

    def analyze_cookies(self, response: requests.Response) -> list[CookieInfo]:

        results = []

        for header in response.raw.headers.getlist("Set-Cookie"):

            parts = header.split(";")

            name, separator, _ = parts[0].partition("=")
            name = name.strip()
            if not separator or not name:
                continue

            attributes = {}

            for part in parts[1:]:
                key, _, value = part.strip().partition("=")
                attributes[key.lower()] = value.strip()

            results.append(
                CookieInfo(
                    name=name,
                    secure="secure" in attributes,
                    http_only="httponly" in attributes,
                    same_site=attributes.get("samesite")
                )
            )

        return results

    def analyze_redirects(self, response: requests.Response) -> list[RedirectInfo]:
        return [
            RedirectInfo(
                url=redirect.url,
                status_code=redirect.status_code,
                location=redirect.headers.get("Location")
            )
            for redirect in response.history
        ]
