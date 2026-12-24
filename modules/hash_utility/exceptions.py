from core.exceptions import CoreException


class HashError(CoreException):
    pass


class UnsupportedAlgorithmError(HashError):
    pass


class HashFileError(HashError):
    pass


class HashValidationError(HashError):
    pass
