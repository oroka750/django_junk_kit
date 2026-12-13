import base64, binascii
from .exceptions import Malformed

def base64url_to_bytes(val: str) -> bytes:
    if not isinstance(val, str):
        raise Malformed()

    # Base64URL without padding.
    if "=" in val:
        raise Malformed()

    try:
        padding = "=" * (-len(val) % 4)

        return base64.b64decode(
            val + padding,
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError):
        raise Malformed()


def bytes_to_base64url(val: bytes) -> str:
    if not isinstance(val, bytes):
        raise TypeError()

    return base64.urlsafe_b64encode(val).rstrip(b"=").decode("ascii")