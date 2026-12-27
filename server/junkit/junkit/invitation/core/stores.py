import threading, time

from abc import ABC, abstractmethod
from redis import Redis

from ..helpers.exceptions import InvalidArgument

class AbstractBaseInvitationStore(ABC):
    @abstractmethod
    def store_inv(self, key: str, inviter_id: str, ex: int) -> None:
        pass

    @abstractmethod
    def pop_inv(self, key: str) -> str:
        pass


class InvitationStoreLocMem(AbstractBaseInvitationStore):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._storage: dict[str, tuple[str, float]] = {}

    def store_inv(self, key: str, inviter_id: str, ex: int) -> None:
        if not isinstance(key, str):
            raise InvalidArgument()
        if not isinstance(inviter_id, str):
            raise InvalidArgument()
        if type(ex) is not int:
            raise InvalidArgument()

        with self._lock:
            self._storage[key] = (inviter_id, time.monotonic() + ex)

    def pop_inv(self, key: str) -> str | None:
        if not isinstance(key, str) or not key:
            raise InvalidArgument("key must be a non-empty str.")

        with self._lock:
            item = self._storage.pop(key, None)
        if item is None or item[1] <= time.monotonic():
            return None
        return item[0]


class InvitationStoreRedis(AbstractBaseInvitationStore):
    def __init__(self, client: Redis) -> None:
        if not isinstance(client, Redis):
            raise InvalidArgument("client must be an instance of Redis.")
        
        self.client = client

    def store_inv(self, key: str, inviter_id: str, ex: int) -> None:
        if not isinstance(key, str):
            raise InvalidArgument()
        if not isinstance(inviter_id, str):
            raise InvalidArgument()
        if type(ex) is not int:
            raise InvalidArgument()

        self.client.set(key, inviter_id, ex=ex)

    def pop_inv(self, key: str) -> str | None:
        if not isinstance(key, str) or not key:
            raise InvalidArgument("key must be a non-empty str.")

        value = self.client.getdel(key)
        return value.decode() if isinstance(value, bytes) else value