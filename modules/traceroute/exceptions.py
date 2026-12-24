from core.exceptions import CoreException


class TracerouteError(CoreException):
    pass


class TracerouteResolutionError(TracerouteError):
    pass


class TracerouteExecutionError(TracerouteError):
    pass


class TracerouteTimeoutError(TracerouteError):
    pass
