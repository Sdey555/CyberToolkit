from core.exceptions import CoreException

class HTTPAnalyzerError(CoreException):
    pass


class InvalidURLError(HTTPAnalyzerError):
    pass


class HTTPConnectionError(HTTPAnalyzerError):
    pass


class HTTPTimeoutError(HTTPAnalyzerError):
    pass


class HTTPSSLError(HTTPAnalyzerError):
    pass
