from ....junkit.pow.helpers.get_hash import get_hash
from ....junkit.pow.helpers.structs import HashAlgorithm

def solve_pow(challenge: bytes, difficulty: int, nonce_min: int, algorithm: HashAlgorithm) -> bytes:
    nonce = bytearray([0] * nonce_min)
    hash = get_hash(algorithm)

    required_bytes = difficulty // 8
    required_bits = difficulty % 8

    while len(nonce) <= 8:     # nonce_max_size
        digest = hash(challenge + nonce).digest()

        is_valid = True
        for i in range(required_bytes):
            if digest[i] != 0:
                is_valid = False
                break
        if is_valid and required_bits > 0:
            mask = (0xFF << (8 - required_bits)) & 0xFF
            if (digest[required_bytes] & mask) != 0:
                is_valid = False
        if is_valid:
            return bytes(nonce)

        is_overflow = True
        for i in range(len(nonce)):
            nonce[i] = (nonce[i] + 1) % 256
            if nonce[i] != 0:
                is_overflow = False
                break
        if is_overflow:
            nonce.append(0)

    raise ValueError("Mining failed.")