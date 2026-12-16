import json, threading, time
from abc import ABC, abstractmethod
from cryptography.fernet import Fernet, InvalidToken
from redis import Redis, RedisError

from ..helpers.exceptions import InvalidArgument, StoreError
from ..helpers.structs import WebAuthnChallenge

class AbstractBaseWebAuthnChallengeStore(ABC):
    @abstractmethod
    def store_challenge(
        self,
        fernet: Fernet,
        challenge_key: str,
        challenge: WebAuthnChallenge,
        expiry: int,
    ) -> None:
        """Store a challenge for the given number of milliseconds."""

    @abstractmethod
    def pop_challenge(
        self,
        fernet: Fernet,
        challenge_key: str
    ) -> WebAuthnChallenge | None:
        """Atomically read and consume a challenge."""


class WebAuthnChallengeStoreLocMem(AbstractBaseWebAuthnChallengeStore):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._storage: dict[str, tuple[bytes, float]] = {}

    def store_challenge(
        self,
        fernet: Fernet,
        challenge_key: str,
        challenge: WebAuthnChallenge,
        expiry: int,
    ) -> None:
        if not isinstance(fernet, Fernet):
            raise InvalidArgument("fernet must be a Fernet.")
        if not isinstance(challenge_key, str) or not challenge_key:
            raise InvalidArgument("challenge_key must be a non-empty str.")
        if not isinstance(challenge, WebAuthnChallenge):
            raise InvalidArgument("challenge must be a WebAuthnChallenge.")
        if type(expiry) is not int or expiry <= 0:
            raise InvalidArgument("expiry must be a positive integer.")

        expire_at = time.monotonic() + expiry / 1000
        with self._lock:
            try:
                challenge_serialized = json.dumps(challenge.to_json(), separators=(",", ":")).encode('utf-8')
                challenge_token = fernet.encrypt(challenge_serialized)
                self._storage[challenge_key] = (challenge_token, expire_at)
            except (TypeError, ValueError, InvalidArgument, InvalidToken) as e:
                raise StoreError() from e

    def pop_challenge(
        self, 
        fernet: Fernet,
        challenge_key: str
    ) -> WebAuthnChallenge | None:
        if not isinstance(fernet, Fernet):
            raise InvalidArgument("fernet must be a Fernet.")
        if not isinstance(challenge_key, str) or not challenge_key:
            raise InvalidArgument("challenge_key must be a non-empty str.")

        with self._lock:
            stored = self._storage.pop(challenge_key, None)
            if stored is None:
                return None

            challenge_token, expire_at = stored
            if time.monotonic() >= expire_at:
                return None

            try:
                challenge_serialized = fernet.decrypt(challenge_token)
                return WebAuthnChallenge.from_json(challenge_serialized.decode('utf-8'))
            except (TypeError, ValueError, UnicodeDecodeError, InvalidArgument, InvalidToken) as e:
                raise StoreError() from e


class WebAuthnChallengeStoreRedis(AbstractBaseWebAuthnChallengeStore):
    """Concrete challenge store implementation backed by Redis.

    Stores ceremony challenges with a millisecond TTL (PX) and provides atomic
    retrieval and deletion (`GETDEL`) for replay attack prevention.
    """
    def __init__(self, cache_client: Redis) -> None:
        if not isinstance(cache_client, Redis):
            raise InvalidArgument("cache_client must be an instance of Redis.")
        
        self.cache_client = cache_client

    def store_challenge(
        self,
        fernet: Fernet,
        challenge_key: str,
        challenge: WebAuthnChallenge,
        expiry: int,
    ) -> None:
        if not isinstance(fernet, Fernet):
            raise InvalidArgument("fernet must be a Fernet.")
        if not isinstance(challenge_key, str) or not challenge_key:
            raise InvalidArgument("challenge_key must be a non-empty str.")
        if not isinstance(challenge, WebAuthnChallenge):
            raise InvalidArgument("challenge must be a WebAuthnChallenge.")
        if type(expiry) is not int or expiry <= 0:
            raise InvalidArgument("expiry must be a positive integer.")
        
        try:
            challenge_serialized = json.dumps(challenge.to_json(), separators=(",", ":")).encode('utf-8')
            challenge_token = fernet.encrypt(challenge_serialized)
            self.cache_client.set(challenge_key, challenge_token, px=expiry)
        except (RedisError, TypeError, ValueError) as e:
            raise StoreError() from e

    def pop_challenge(
        self, 
        fernet: Fernet,
        challenge_key: str
    ) -> WebAuthnChallenge | None:
        if not isinstance(fernet, Fernet):
            raise InvalidArgument("fernet must be a Fernet.")
        if not isinstance(challenge_key, str) or not challenge_key:
            raise InvalidArgument("challenge_key must be a non-empty str.")

        try:
            challenge_token = self.cache_client.getdel(challenge_key)
            if challenge_token is None:
                return None

            challenge_serialized = fernet.decrypt(challenge_token)
            return WebAuthnChallenge.from_json(challenge_serialized.decode('utf-8'))

        except (RedisError, ValueError, TypeError, InvalidArgument, InvalidToken) as e:
            raise StoreError() from e