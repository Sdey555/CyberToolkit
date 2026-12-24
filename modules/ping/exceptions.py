from core.exceptions import CoreException

class PingError(CoreException):
    pass


class PingResolutionError(PingError):
    pass


class PingExecutionError(PingError):
    pass


class PingTimeoutError(PingError):
    pass
