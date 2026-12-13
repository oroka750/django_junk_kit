import socket, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from django.test import TestCase

from ....webkit.pow.core.managers import PowManager
from ....webkit.pow.core.stores import PowTokenStoreLocMem, PowTokenStoreRedis
from ....webkit.pow.helpers.exceptions import InsufficientTokens, InvalidArgument


class TestPowTokenStoreLocMem(TestCase):
    def setUp(self):
        self.token_store = PowTokenStoreLocMem()
        self.manager = PowManager(
            difficulty=1,
            challenge_timeout=100,
            token_grant=3,
            token_cost=1,
            token_store=self.token_store,
        )
        self.assertIs(self.manager.token_store, self.token_store)
        self.token_key = "pow_response:test_locmem_token_key"

    def testConsumeTokenInitializationAndConsumption(self):
        # First-time hit: grant=3, cost=1 -> initializes to 2, returns 2
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=3,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 2)

        # Subsequent hit: consumes 1 more -> returns 1
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=3,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 1)

    def testInsufficientTokens(self):
        # Initialize with 1 token remaining (grant=2, cost=1)
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=2,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 1)

        # Consume the last token (cost=1 -> remaining becomes 0)
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=2,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 0)

        # Exhausted
        with self.assertRaises(InsufficientTokens):
            self.token_store.consume_token(
                token_key=self.token_key,
                grant=2,
                cost=1,
                expiry=60
            )

    def testExpiry(self):
        # Initialize with 1 second expiry
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=3,
            cost=1,
            expiry=1
        )
        self.assertEqual(remaining, 2)

        # Simulate expiration
        time.sleep(1.05)

        # After expiry, the key should be re-initialized as new
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=3,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 2)

    def testInvalidArgument(self):
        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(12345, 3, 1, 60)

        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token("", 3, 1, 60)

        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 0, 1, 60)

        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 3, -1, 60)

        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 2, 3, 60)

        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 3, 1, 0)

    def testRaceCondition(self):
        # Pre-initialize key with exactly 1 token remaining (grant=2, cost=1)
        self.token_store.consume_token(self.token_key, 2, 1, 60)

        def consume():
            try:
                self.token_store.consume_token(
                    token_key=self.token_key,
                    grant=2,
                    cost=1,
                    expiry=60
                )
                return True
            except InsufficientTokens:
                return False

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(consume) for _ in range(10)]
            results = [future.result() for future in as_completed(futures)]

        # Exactly 1 thread should succeed, 9 should fail
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 9)


class TestPowTokenStoreRedis(TestCase):
    def setUp(self):
        try:
            from redis import Redis
            with socket.create_connection(("localhost", 6379), timeout=1):
                pass
            self.cache_client = Redis(host="localhost", port=6379, db=0, socket_connect_timeout=1)
            self.cache_client.ping()
        except Exception:
            self.skipTest("Redis is not available.")

        self.token_store = PowTokenStoreRedis(self.cache_client)
        self.manager = PowManager(
            difficulty=1,
            challenge_timeout=100,
            token_grant=3,
            token_cost=1,
            token_store=self.token_store,
        )
        self.token_key = "pow_response:test_token_key"

    def tearDown(self) -> None:
        if hasattr(self, 'cache_client'):
            try:
                self.cache_client.delete(self.token_key)
            except Exception:
                pass

    def testConsumeTokenInitializationAndConsumption(self):
        """
        1. Test first-time consumption (initializes grant - cost with TTL).
        2. Test subsequent consumption (decrements by cost).
        """
        # 1. First-time hit: grant=3, cost=1 -> initializes to 2, returns 2
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=3,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 2)

        # Verify TTL was set correctly
        ttl = self.cache_client.ttl(self.token_key)
        self.assertTrue(0 < ttl <= 60)

        # 2. Subsequent hit: consumes 1 more -> returns 1
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=3,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 1)

    def testInsufficientTokens(self):
        """
        Test if it raises InsufficientTokens when remaining tokens are less than cost.
        """
        # Initialize with 1 token remaining (grant=2, cost=1)
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=2,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 1)

        # Consume the last token (cost=1 -> remaining becomes 0, succeeds)
        remaining = self.token_store.consume_token(
            token_key=self.token_key,
            grant=2,
            cost=1,
            expiry=60
        )
        self.assertEqual(remaining, 0)

        # Try consuming again when tokens are exhausted (should raise InsufficientTokens)
        with self.assertRaises(InsufficientTokens):
            self.token_store.consume_token(
                token_key=self.token_key,
                grant=2,
                cost=1,
                expiry=60
            )

    def testInitialCostExceedsGrant(self):
        """
        Test if first-time consumption fails if cost is greater than grant.
        """
        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(
                token_key=self.token_key,
                grant=1,
                cost=3,
                expiry=60
            )

    def testInvalidArgument(self):
        """
        Test if consume_token rejects invalid arguments.
        """
        # Invalid token_key type
        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(12345, 3, 1, 60)

        # Invalid grant (non-positive)
        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 0, 1, 60)

        # Invalid cost (non-positive)
        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 3, -1, 60)

        # Grant less than cost
        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 2, 3, 60)

        # Invalid expiry (non-positive)
        with self.assertRaises(InvalidArgument):
            self.token_store.consume_token(self.token_key, 3, 1, 0)

    def testRaceCondition(self):
        """
        Test atomicity of the Redis Lua script under concurrent requests.
        """
        # Pre-initialize key with exactly 1 token remaining
        self.cache_client.set(self.token_key, 1, 60)

        def consume():
            try:
                self.token_store.consume_token(
                    token_key=self.token_key,
                    grant=3,
                    cost=1,
                    expiry=60
                )
                return True
            except InsufficientTokens:
                return False

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [
                executor.submit(consume)
                for _ in range(10)
            ]
            results = [
                future.result()
                for future in as_completed(futures)
            ]

        # Exactly 1 thread should succeed, 9 should fail due to insufficient tokens
        self.assertEqual(results.count(True), 1)
        self.assertEqual(results.count(False), 9)
        self.assertEqual(int(self.cache_client.get(self.token_key)), 0)
