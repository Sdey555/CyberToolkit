from core.exceptions import Core_Exception

class SslInspectionError(Core_Exception):
    pass

class DomainNotFoundError(SslInspectionError):
    pass

class NoHostnameError(SslInspectionError):
    pass

class InvalidHostnameError(SslInspectionError):
    pass

class InvalidPort(SslInspectionError):
    pass

class InvalidSchemeError(SslInspectionError):
    def __init__(scheme):
        super().__init__(
            f"{scheme} scheme is not allowed!"
            f"Only https scheme is allowed!"
        )

class ConnectionError(SslInspectionError):
    pass