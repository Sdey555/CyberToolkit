from core.exceptions import CoreException


class PasswordError(CoreException):
    pass


class PasswordGenerationError(PasswordError):
    pass


class PasswordValidationError(PasswordError):
    pass