import threading, time

from abc import ABC, abstractmethod
from redis import Redis
from typing import Any

from ..helpers.exceptions import InvalidArgument, InsufficientTokens

class AbstractBasePowTokenStore(ABC):
    @abstractmethod
    def consume_token(
        self,
        token_key: str,
        grant: int,
        cost: int,
        expiry: int
    ) -> int:
        """
        Consumes pow token from cache storage.
        If token_key is not found, it initializes the token balance.

        Arguments:
            token_key: cache key to query cache storage with.
            grant: number to be set as default when the token_key is not found.
            cost: number to subtract from token value.
            expiry: ttl to be set when the token_key is not found.

        Returns:
            an integer representing remainig tokens.
        """


class PowTokenStoreLocMem(AbstractBasePowTokenStore):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._storage: dict[str, tuple[int, float]] = {}  # key -> (tokens, expire_at)

    def consume_token(
        self,
        token_key: str,
        grant: int,
        cost: int,
        expiry: int
    ) -> int:
        if not isinstance(token_key, str) or not token_key:
            raise InvalidArgument("token_key must be a non-empty str.")

        if type(grant) is not int or grant <= 0:
            raise InvalidArgument("grant must be a positive integer.")

        if type(cost) is not int or cost < 0:
            raise InvalidArgument("cost must be a non-negative integer.")

        if grant < cost:
            raise InvalidArgument("cost must be less than grant.")

        if type(expiry) is not int or expiry <= 0:
            raise InvalidArgument("expiry must be a positive integer.")

        now = time.monotonic()
        with self._lock:
            stored = self._storage.get(token_key)
            if stored is not None:
                tokens, expire_at = stored
                if now < expire_at:
                    if tokens < cost:
                        raise InsufficientTokens("token is insufficient.")

                    new_tokens = tokens - cost
                    self._storage[token_key] = (new_tokens, expire_at)
                    return new_tokens

                del self._storage[token_key]

            initial_tokens = grant - cost
            if initial_tokens < 0:
                raise InsufficientTokens("token is insufficient.")
            self._storage[token_key] = (initial_tokens, now + expiry)
            return initial_tokens


class PowTokenStoreRedis(AbstractBasePowTokenStore):
    cache_client: Redis

    def __init__(self, cache_client: Redis) -> None:
        if not isinstance(cache_client, Redis):
            raise InvalidArgument("cache_client must be an instance of Redis.")
        self.cache_client = cache_client

    def consume_token(
        self,
        token_key: str,
        grant: int,
        cost: int,
        expiry: int
    ) -> int:
        # validate args.
        if not isinstance(token_key, str):
            raise InvalidArgument("token_key must be a str..")

        if type(grant) is not int or grant <= 0:
            raise InvalidArgument("grant must be a positive integer.")

        if type(cost) is not int or cost < 0:
            raise InvalidArgument("cost must be a non-negative integer.")

        if grant < cost:
            raise InvalidArgument("cost must be less than grant.")

        if type(expiry) is not int or expiry <= 0:
            raise InvalidArgument("expiry must be a positive integer.")

        # consume token
        CONSUME_TOKEN_LUA = """
        local response_key = KEYS[1]
        local grant = tonumber(ARGV[1])
        local cost = tonumber(ARGV[2])
        local expiry = tonumber(ARGV[3])

        local initial_tokens = grant - cost
        if initial_tokens < 0 then
            return -1
        end

        local remaining_tokens = tonumber(redis.call("GET", response_key))

        if remaining_tokens then
            if remaining_tokens < cost then
                return -1
            end

            return redis.call("DECRBY", response_key, cost)
        end

        redis.call("SET", response_key, initial_tokens, "EX", expiry)
        return initial_tokens
        """

        remaining_tokens = self.cache_client.eval(
            CONSUME_TOKEN_LUA,
            1,
            token_key,
            grant,
            cost,
            expiry
        )

        if remaining_tokens == -1:
            raise InsufficientTokens("token is insufficient.")

        return remaining_tokens