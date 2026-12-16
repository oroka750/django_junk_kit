from __future__ import annotations

import json

from django.test import SimpleTestCase
from webauthn.helpers import bytes_to_base64url

from ....junkit.auth.helpers.exceptions import InvalidArgument
from ....junkit.auth.helpers.structs import (
    AttachmentHint,
    AttestationType,
    AuthenticationAlgorithm,
    BiometricAccuracyDescriptor,
    DisplayPNGCharacteristicsDescriptor,
    KeyProtection,
    MatcherProtection,
    MetadataStatement,
    MultiDeviceCredentialSupport,
    ProtocolFamily,
    PublicKeyRepresentationFormat,
    RGBPaletteEntry,
    TcDisplay,
    UserVerificationMethod,
    VerificationMethodDescriptor,
    Version,
    WebAuthnCeremonyType,
    WebAuthnChallenge,
)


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


class MetadataStatementTests(SimpleTestCase):
    def make_valid_kwargs(self, **overrides):
        base = {
            "legal_header": "https://fidoalliance.org/metadata/metadata-statement-legal-header/",
            "aaguid": "00112233-4455-6677-8899-aabbccddeeff",
            "description": "Test FIDO2 Authenticator",
            "authenticator_version": 1,
            "protocol_family": ProtocolFamily.FIDO2,
            "schema": 3,
            "upv": [Version(major=1, minor=0)],
            "authentication_algorithms": [AuthenticationAlgorithm.SECP256R1_ECDSA_SHA256_RAW],
            "public_key_alg_and_encodings": [PublicKeyRepresentationFormat.COSE],
            "attestation_types": [AttestationType.BASIC_FULL],
            "key_protection": [KeyProtection.HARDWARE, KeyProtection.TEE],
            "matcher_protection": [MatcherProtection.ON_CHIP],
            "tc_display": [],
            "attestation_root_certificates": ["AQID"],
        }
        base.update(overrides)
        return base

    def test_valid_creation_and_json_round_trip(self):
        stmt = MetadataStatement(
            **self.make_valid_kwargs(
                friendly_names={"en-US": "Test Key"},
                user_verification_details=[[
                    VerificationMethodDescriptor(
                        user_verification_method=UserVerificationMethod.FINGERPRINT_INTERNAL,
                        ba_desc=BiometricAccuracyDescriptor(self_attested_frr=0.01),
                    )
                ]],
                tc_display=[TcDisplay.ANY, TcDisplay.TEE],
                tc_display_content_type="image/png",
                tc_display_png_characteristics=[
                    DisplayPNGCharacteristicsDescriptor(
                        width=320,
                        height=240,
                        bit_depth=8,
                        color_type=3,
                        compression=0,
                        filter=0,
                        interlace=0,
                        plte=[RGBPaletteEntry(r=0, g=0, b=0)],
                    )
                ],
                cx_config_url="https://example.com/cx",
            )
        )

        payload = stmt.to_json()
        self.assertIn("tcDisplayPNGCharacteristics", payload)
        self.assertIn("cxConfigURL", payload)
        self.assertNotIn("aaid", payload)
        self.assertEqual(MetadataStatement.from_json(payload), stmt)

        # Unknown keys are ignored per FIDO MDS spec
        payload_with_extra = dict(payload, unknownFutureField="ignored")
        self.assertEqual(MetadataStatement.from_json(json.dumps(payload_with_extra)), stmt)

    def test_from_json_rejects_null_and_invalid_types(self):
        stmt = MetadataStatement(**self.make_valid_kwargs())
        payload = stmt.to_json()
        payload["aaid"] = None
        with self.assertRaises(ValueError):
            MetadataStatement.from_json(payload)

        with self.assertRaises(TypeError):
            MetadataStatement.from_json("[]")

    def test_validation_rules(self):
        invalid_cases = [
            {"schema": 2},
            {"aaguid": None},
            {"aaid": "1234#5678"},
            {"protocol_family": ProtocolFamily.UAF, "aaguid": None, "aaid": None},
            {"description": "非ASCII"},
            {"description": "a" * 201},
            {"friendly_names": {"ja-JP": "テスト"}},
            {"attestation_certificate_key_identifiers": ["NOTHEX"]},
            {"attestation_root_certificates": ["not-valid-base64!"]},
            {"attestation_types": [AttestationType.BASIC_SURROGATE], "attestation_root_certificates": ["AQID"]},
            {"attestation_types": [AttestationType.ECDAA], "ecdaa_trust_anchors": None},
            {"tc_display": [TcDisplay.ANY], "tc_display_content_type": None},
            {"tc_display": [TcDisplay.TEE], "tc_display_content_type": "text/plain"},
            {"tc_display": [TcDisplay.ANY], "tc_display_content_type": "image/png", "tc_display_png_characteristics": None},
            {"tc_display": [TcDisplay.ANY, TcDisplay.TEE, TcDisplay.HARDWARE], "tc_display_content_type": "text/plain"},
            {"key_protection": [KeyProtection.SOFTWARE, KeyProtection.HARDWARE]},
            {"key_protection": [KeyProtection.TEE, KeyProtection.SECURE_ELEMENT]},
            {"key_protection": [KeyProtection.REMOTE_HANDLE]},
            {"key_protection": [KeyProtection.SYNC_FABRIC], "multi_device_credential_support": MultiDeviceCredentialSupport.UNSUPPORTED},
            {"attachment_hint": [AttachmentHint.INTERNAL, AttachmentHint.USB if hasattr(AttachmentHint, "USB") else AttachmentHint.WIRED]},
            {"attachment_hint": [AttachmentHint.EXTERNAL]},
        ]
        for overrides in invalid_cases:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                MetadataStatement(**self.make_valid_kwargs(**overrides))
