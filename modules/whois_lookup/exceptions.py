from core.exceptions import Core_Exception

class WhoIsLookUpError(Core_Exception):
    def __init__(self, *args):
        super().__init__(*args)

class InvalidDomainError(WhoIsLookUpError):
    pass

class DomainNotFound(WhoIsLookUpError):
    pass

class WhoIsServerError(WhoIsLookUpError):
    pass
