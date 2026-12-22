from core.exceptions import CoreException

class WhoIsLookUpError(CoreException):
    def __init__(self, *args):
        super().__init__(*args)

class InvalidDomainError(WhoIsLookUpError):
    pass

class DomainNotFound(WhoIsLookUpError):
    pass

class WhoIsServerError(WhoIsLookUpError):
    pass
