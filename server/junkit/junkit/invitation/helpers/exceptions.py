class StoreError(Exception):
    """Raised when an underlying challenge store fails."""


class InvalidArgument(Exception):
    """Raised when an argument fails type, value, or state validation."""


class BadResponse(Exception):
    """Raised when a WebAuthn client response fails verification or parsing."""


class BadUser(Exception):
    """Raised when no valid credential or user record can be found."""


class BadSession(Exception):
    """Raised when a ceremony session is missing, expired, or mismatched."""
