from core.exceptions import CoreException


class ReconnaissanceError(CoreException):
    pass


class ReconnaissanceValidationError(ReconnaissanceError):
    pass


class ReconnaissanceResolutionError(ReconnaissanceError):
    pass