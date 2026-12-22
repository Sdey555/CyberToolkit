class CoreException(Exception):
    pass

class InvalidOption(CoreException):
    def __init__(self):
        super().__init__(
            "You have enterd invalid option! Please try again."
        )

class InputError(CoreException):
    pass