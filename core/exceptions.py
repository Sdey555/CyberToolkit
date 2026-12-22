class CoreException(Exception):
    pass

class InvalidOption(CoreException):
    def __init__(self):
        super().__init__(
            "You have entered invalid option! Please try again."
        )

class InputError(CoreException):
    pass