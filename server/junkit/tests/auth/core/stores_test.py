import json

from concurrent.futures import ThreadPoolExecutor
from cryptography.fernet import Fernet, InvalidToken
from django.test import SimpleTestCase
from redis import Redis, RedisError
from unittest.mock import MagicMock, patch

from ....junkit.auth.core import stores
from ....junkit.auth.core.stores import WebAuthnChallengeStoreLocMem, WebAuthnChallengeStoreRedis
from ....junkit.auth.helpers.exceptions import InvalidArgument, StoreError
from ....junkit.auth.helpers.structs import WebAuthnChallenge, WebAuthnCeremonyType


class WebAuthnChallengeStoreLocMemTests(SimpleTestCase):
    def setUp(self):
        self.key = Fernet.generate_key()
        self.fernet = Fernet(self.key)
        self.store = WebAuthnChallengeStoreLocMem()
        self.challenge = WebAuthnChallenge(
            challenge=b"challenge",
            ceremony_type=WebAuthnCeremonyType.AUTHENTICATION,
            user_id="user-1",
        )

    def test_store_and_pop_challenge(self):
        self.store.store_challenge(self.fernet, "ceremony-1", self.challenge, 60_000)

        self.assertEqual(self.store.pop_challenge(self.fernet, "ceremony-1"), self.challenge)
        self.assertIsNone(self.store.pop_challenge(self.fernet, "ceremony-1"))

    def test_expired_challenges_are_not_returned(self):
        with patch.object(stores.time, "monotonic", side_effect=[10.0, 10.061, 10.062]):
            self.store.store_challenge(self.fernet, "ceremony-1", self.challenge, 60)

            self.assertIsNone(self.store.pop_challenge(self.fernet, "ceremony-1"))

    def test_pop_is_atomic(self):
        self.store.store_challenge(self.fernet, "ceremony-1", self.challenge, 60_000)

        with ThreadPoolExecutor(max_workers=8) as executor:
            results = list(executor.map(lambda _: self.store.pop_challenge(self.fernet, "ceremony-1"), range(8)))

        self.assertEqual(results.count(self.challenge), 1)
        self.assertEqual(results.count(None), 7)

    def test_invalid_store_arguments_raise(self):
        with self.assertRaises(InvalidArgument):
            self.store.store_challenge(self.fernet, "ceremony-1", self.challenge, 0)
        with self.assertRaises(InvalidArgument):
            self.store.store_challenge(self.fernet, "", self.challenge, 1)
        with self.assertRaises(InvalidArgument):
            self.store.store_challenge(self.fernet, "ceremony-1", object(), 1)  # type: ignore[arg-type]
        with self.assertRaises(InvalidArgument):
            self.store.pop_challenge(self.fernet, "")

    def test_store_and_pop_errors_are_wrapped(self):
        bad_encrypt_fernet = MagicMock(spec=Fernet)
        bad_encrypt_fernet.encrypt.side_effect = TypeError("invalid payload")
        with self.assertRaises(StoreError):
            self.store.store_challenge(bad_encrypt_fernet, "ceremony-1", self.challenge, 60_000)

        self.store.store_challenge(self.fernet, "ceremony-1", self.challenge, 60_000)
        wrong_fernet = Fernet(Fernet.generate_key())
        with self.assertRaises(StoreError):
            self.store.pop_challenge(wrong_fernet, "ceremony-1")


class WebAuthnChallengeStoreRedisTests(SimpleTestCase):
    def setUp(self):
        self.client = MagicMock(spec=Redis)
        self.key = Fernet.generate_key()
        self.fernet = Fernet(self.key)
        self.store = WebAuthnChallengeStoreRedis(cache_client=self.client)
        self.challenge = WebAuthnChallenge(
            b"challenge",
            WebAuthnCeremonyType.REGISTRATION,
            user_id="user-1",
            other_info="context",
        )

    def test_init_rejects_non_redis_client(self):
        with self.assertRaises(InvalidArgument):
            WebAuthnChallengeStoreRedis(cache_client=object())

    def test_store_challenge_encrypts_value_and_sets_millisecond_ttl(self):
        self.store.store_challenge(self.fernet, "wa:challenge:1", self.challenge, 60_000)

        self.client.set.assert_called_once()
        args, kwargs = self.client.set.call_args
        self.assertEqual(args[0], "wa:challenge:1")
        self.assertEqual(
            self.fernet.decrypt(args[1]),
            json.dumps(self.challenge.to_json(), separators=(",", ":")).encode(),
        )
        self.assertEqual(kwargs, {"px": 60_000})

    def test_store_challenge_validates_arguments(self):
        invalid_values = (
            ("", self.challenge, 60_000),
            ("wa:challenge:1", object(), 60_000),
            ("wa:challenge:1", self.challenge, True),
        )
        for args in invalid_values:
            with self.subTest(args=args), self.assertRaises(InvalidArgument):
                self.store.store_challenge(self.fernet, *args)

    def test_store_challenge_wraps_redis_errors(self):
        self.client.set.side_effect = RedisError("connection failed")
        with self.assertRaises(StoreError):
            self.store.store_challenge(self.fernet, "wa:challenge:1", self.challenge, 60_000)

    def test_pop_challenge_uses_atomic_getdel(self):
        serialized = json.dumps(self.challenge.to_json(), separators=(",", ":")).encode()
        self.client.getdel.return_value = self.fernet.encrypt(serialized)
        self.assertEqual(self.store.pop_challenge(self.fernet, "wa:challenge:1"), self.challenge)
        self.client.getdel.assert_called_once_with("wa:challenge:1")

    def test_pop_challenge_returns_none_when_missing(self):
        self.client.getdel.return_value = None
        self.assertIsNone(self.store.pop_challenge(self.fernet, "wa:challenge:1"))

    def test_read_errors_and_invalid_keys_are_reported(self):
        with self.assertRaises(InvalidArgument):
            self.store.pop_challenge(self.fernet, "")

        self.client.getdel.side_effect = RedisError("connection failed")
        with self.assertRaises(StoreError):
            self.store.pop_challenge(self.fernet, "wa:challenge:1")

        self.client.getdel.return_value = b"not-json"
        with self.assertRaises(StoreError):
            self.store.pop_challenge(self.fernet, "wa:challenge:1")
