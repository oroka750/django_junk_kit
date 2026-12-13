from __future__ import annotations

import json

from django.test import SimpleTestCase
from webauthn.helpers import bytes_to_base64url

from ....webkit.auth.helpers.exceptions import InvalidArgument
from ....webkit.auth.helpers.structs import WebAuthnChallenge, WebAuthnCeremonyType


class WebAuthnChallengeTests(SimpleTestCase):
    def test_valid_creation_and_json_round_trip(self):
        challenge = WebAuthnChallenge(
            challenge=b"test_challenge_bytes",
            ceremony_type=WebAuthnCeremonyType.REGISTRATION,
            user_id="user-1",
            other_info="context",
        )

        self.assertEqual(
            challenge.to_json(),
            {
                "challenge": bytes_to_base64url(challenge.challenge),
                "ceremony_type": WebAuthnCeremonyType.REGISTRATION.value,
                "user_id": "user-1",
                "other_info": "context",
            },
        )
        self.assertEqual(WebAuthnChallenge.from_json(challenge.to_json()), challenge)
        serialized = json.dumps(challenge.to_json()).encode("utf-8")
        self.assertEqual(WebAuthnChallenge.from_json(serialized), challenge)

    def test_invalid_values_are_rejected(self):
        for kwargs in (
            {"challenge": b""},
            {"challenge": "not-bytes"},
            {"challenge": b"challenge", "user_id": ""},
            {"challenge": b"challenge", "user_id": 1},
            {"challenge": b"challenge", "other_info": ""},
            {"challenge": b"challenge", "other_info": 1},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                WebAuthnChallenge(
                    ceremony_type=WebAuthnCeremonyType.AUTHENTICATION,
                    **kwargs,
                )

        with self.assertRaises(InvalidArgument):
            WebAuthnChallenge(
                challenge=b"challenge",
                ceremony_type="registration",
            )

    def test_malformed_json_is_rejected(self):
        for value in ("not-json", {}, {"u": "user-1"}):
            with self.subTest(value=value), self.assertRaises(InvalidArgument):
                WebAuthnChallenge.from_json(value)
