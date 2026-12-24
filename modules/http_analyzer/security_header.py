from .models import SecurityHeaderInfo


SECURITY_HEADERS = {
    "strict-transport-security":
        "Enforces HTTPS connections.",

    "content-security-policy":
        "Restricts allowed content sources and helps mitigate XSS.",

    "x-frame-options":
        "Helps prevent clickjacking attacks.",

    "x-content-type-options":
        "Prevents MIME-type sniffing when set to nosniff.",

    "referrer-policy":
        "Controls referrer information disclosure.",

    "permissions-policy":
        "Restricts access to browser features."
}


def analyze_security_headers(headers: dict[str, str]) -> list[SecurityHeaderInfo]:

    headers = {key.lower(): value for key, value in headers.items()}
    results = []

    for name, description in SECURITY_HEADERS.items():

        value = headers.get(name)
        present = value is not None

        status = "Present" if present else "Missing"

        if present and not value.strip():
            status = "Warning"

        elif name == "x-content-type-options" and present:
            if value.strip().lower() != "nosniff":
                status = "Warning"

        elif name == "x-frame-options" and present:
            if value.strip().lower() not in (
                "deny", "sameorigin"
            ):
                status = "Warning"

        elif name == "content-security-policy" and not present:
            if "content-security-policy-report-only" in headers:
                status = "Report Only"
                value = headers["content-security-policy-report-only"]

        results.append(
            SecurityHeaderInfo(
                name=name,
                present=present,
                value=value,
                status=status,
                description=description
            )
        )

    return results
