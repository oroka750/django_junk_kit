import hashlib
from typing import Callable

from .exceptions import InvalidArgument
from .structs import HashAlgorithm


HASH_MAP: dict[HashAlgorithm, Callable] = {
    HashAlgorithm.SHA256: hashlib.sha256,
    HashAlgorithm.SHA512: hashlib.sha512
}

def get_hash(enum: HashAlgorithm) -> Callable:
    if not isinstance(enum, HashAlgorithm):
        raise InvalidArgument("enum must be HashAlgorithm object.")

    function = HASH_MAP.get(enum)
    if not isinstance(function, Callable):
        raise ValueError("Unsupported algorithm.")

    return function