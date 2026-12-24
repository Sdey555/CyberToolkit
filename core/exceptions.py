class CoreException(Exception):
    """Base exception for expected toolkit errors."""


class InvalidOption(CoreException):
    def __init__(self, message: str = "Invalid option. Please try again."):
        super().__init__(message)


class InputError(CoreException):
    """CLI numeric input could not be converted."""
