from unittest.mock import patch
from datetime import datetime
from dataclasses import replace
from django.test import TestCase

from ....junkit.pow.core.stores import PowTokenStoreLocMem
from ....junkit.pow.core.managers import PowManager
from ....junkit.pow.helpers.converters import bytes_to_base64url
from ....junkit.pow.helpers.structs import PowResponse
from ....junkit.pow.helpers.exceptions import BadNonce, BadOptions
from .._helpers.solve_pow import solve_pow


class TestPowManager(TestCase):
    def setUp(self):
        self.token_store = PowTokenStoreLocMem()
        self.manager = PowManager(
            difficulty=1,
            challenge_timeout=100,
            challenge_timein=0,
            token_store=self.token_store,
        )
        self.manager._finalize()
        self.assertIs(self.manager.token_store, self.token_store)
        self.responses = []

    def tearDown(self) -> None:
        self.cleanUpStorage()

    def cleanUpStorage(self):
        self.token_store._storage.clear()

    def testVerifyResponse(self):
        """
        1. Test if it rejects an expired response (+ test expiry boundary).
        2. Test if it rejects a response with tampered options.
        3. Test if it rejects a response when tokens are exhausted (replay / overuse).
        4. Test if it rejects a response before timein.
        """
        with patch.object(self.token_store, 'consume_token', return_value=0):
            # 1. Test if it rejects an expired response (+ test expiry boundary).
            signing_time = int(datetime(3000, 1, 1, 1, 0, 0, 0).timestamp())
            verifying_time_a = signing_time + 101
            verifying_time_b = signing_time + 100
            with patch('time.time', return_value=signing_time):
                options = self.manager.generate_options()
                nonce = solve_pow(challenge=options.challenge, difficulty=options.difficulty, nonce_min=options.nonceMinSize, algorithm=options.algorithm)
                response = PowResponse(options=options, nonce=nonce)

            with patch('time.time', return_value=verifying_time_a):
                with self.assertRaises(BadOptions):
                    self.manager.verify_response(response)

            with patch('time.time', return_value=verifying_time_b):
                self.manager.verify_response(response)

        # 2. Test if it rejects a response with tampered options.
        options = self.manager.generate_options()
        nonce = solve_pow(challenge=options.challenge, difficulty=options.difficulty, nonce_min=options.nonceMinSize, algorithm=options.algorithm)
        response = PowResponse(options=options, nonce=nonce)
        self.manager.verify_response(response)

        tampered_options = [
            replace(options, challenge=b"tampered"),
            replace(options, difficulty=options.difficulty + 1),
            replace(options, signingTime=options.signingTime + 1),
            replace(options, timeout=options.timeout + 1),
            replace(options, timein=options.timein + 1),
            replace(options, nonceMinSize=options.nonceMinSize + 1),
            replace(options, signature=b"tampered"),
        ]
        for opt in tampered_options:
            tampered_response = PowResponse(
                options=opt,
                nonce=nonce,
            )
            with self.assertRaises(BadOptions):
                self.manager.verify_response(tampered_response)

        # 3. Test if it rejects a response when tokens are exhausted (overuse/replay).
        # Set grant=1, cost=1 so the single response gets completely exhausted on first use.
        options = self.manager.generate_options()
        nonce = solve_pow(challenge=options.challenge, difficulty=options.difficulty, nonce_min=options.nonceMinSize, algorithm=options.algorithm)
        response = PowResponse(options=options, nonce=nonce)
        self.responses.append(response)

        # First use succeeds (consumes the 1 available token)
        self.manager.verify_response(response, token_grant=1, token_cost=1)

        # Second use fails because tokens are now insufficient (raises BadNonce via InsufficientTokens)
        with self.assertRaises(BadNonce):
            self.manager.verify_response(response, token_grant=1, token_cost=1)

        # 4. Test if it rejects a response before timein.
        timein_store = PowTokenStoreLocMem()
        manager_with_timein = PowManager(
            difficulty=1,
            challenge_timeout=100,
            challenge_timein=2,
            token_store=timein_store,
        )
        manager_with_timein._finalize()

        with patch("time.time", return_value=1000):
            options = manager_with_timein.generate_options()

        nonce = solve_pow(
            challenge=options.challenge,
            difficulty=options.difficulty,
            nonce_min=options.nonceMinSize,
            algorithm=options.algorithm,
        )
        response = PowResponse(options=options, nonce=nonce)

        with patch("time.time", return_value=1001):
            with self.assertRaises(BadOptions):
                manager_with_timein.verify_response(response)

        with patch("time.time", return_value=1002):
            manager_with_timein.verify_response(response)
