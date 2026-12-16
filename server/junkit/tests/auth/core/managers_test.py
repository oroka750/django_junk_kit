from contextlib import nullcontext
from django.test import SimpleTestCase
from unittest.mock import MagicMock, patch
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AttestationFormat,
    AuthenticationCredential,
    AuthenticatorAttestationResponse,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialHint,
    PublicKeyCredentialType,
    RegistrationCredential,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from webauthn.helpers.exceptions import InvalidRegistrationResponse
from webauthn.registration.verify_registration_response import VerifiedRegistration

from ....junkit.auth.core import managers
from ....junkit.auth.core.managers import WebAuthnManager
from ....junkit.auth.core.stores import AbstractBaseWebAuthnChallengeStore, WebAuthnChallengeStoreLocMem
from ....junkit.auth.helpers.exceptions import BadResponse, BadSession, BadUser, InvalidArgument
from ....junkit.auth.helpers.structs import WebAuthnChallenge, WebAuthnCeremonyType


class MockChallengeStore(AbstractBaseWebAuthnChallengeStore):
    def __init__(self):
        self.store_challenge_mock = MagicMock()
        self.pop_challenge_mock = MagicMock()

    def store_challenge(self, fernet, challenge_key, challenge, expiry):
        return self.store_challenge_mock(
            fernet=fernet,
            challenge_key=challenge_key,
            challenge=challenge,
            expiry=expiry,
        )

    def pop_challenge(self, fernet, challenge_key):
        return self.pop_challenge_mock(fernet=fernet, challenge_key=challenge_key)

class WebAuthnManagerInitTests(SimpleTestCase):
    def create_manager(self, **kwargs):
        self.challenge_store = kwargs.pop("challenge_store", MockChallengeStore())
        manager = WebAuthnManager(
            rp_id="example.com",
            origin="https://example.com",
            rp_name="Example",
            challenge_store=self.challenge_store,
            **kwargs,
        )
        manager._finalize()
        return manager

    def test_init_sets_defaults_and_normalizes_configuration(self):
        manager = WebAuthnManager(
            rp_id="example.com",
            origin="https://example.com",
            rp_name="Example",
        )

        self.assertEqual(manager.origin, ("https://example.com",))
        self.assertEqual(manager.timeout, 60_000)
        self.assertEqual(manager.attestation, AttestationConveyancePreference.NONE)
        self.assertEqual(
            manager.authenticator_selection.user_verification,
            UserVerificationRequirement.REQUIRED,
        )
        self.assertEqual(
            manager.authenticator_selection.resident_key,
            ResidentKeyRequirement.PREFERRED,
        )
        self.assertFalse(manager.verify_sign_count)
        self.assertEqual(
            manager.supported_pub_key_algs,
            (
                COSEAlgorithmIdentifier.ML_DSA_65,
                COSEAlgorithmIdentifier.ECDSA_SHA_256,
                COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
            ),
        )
        self.assertIsInstance(manager.challenge_store, WebAuthnChallengeStoreLocMem)
        self.assertFalse(manager._finalized)

    def test_init_freezes_mutable_configuration_values(self):
        origins = ["https://example.com"]
        algorithms = [COSEAlgorithmIdentifier.ECDSA_SHA_256]
        hints = []
        certificates = [b"certificate"]
        roots = {AttestationFormat.PACKED: certificates}

        manager = WebAuthnManager(
            rp_id="example.com",
            origin=origins,
            rp_name="Example",
            supported_pub_key_algs=algorithms,
            hints=hints,
            pem_root_certs_bytes_by_fmt=roots,
        )

        origins.append("https://other.example")
        algorithms.clear()
        certificates.clear()
        roots.clear()

        self.assertEqual(manager.origin, ("https://example.com",))
        self.assertEqual(manager.supported_pub_key_algs, (COSEAlgorithmIdentifier.ECDSA_SHA_256,))
        self.assertEqual(
            manager.pem_root_certs_bytes_by_fmt,
            {AttestationFormat.PACKED: (b"certificate",)},
        )
        self.assertEqual(manager.hints, ())

    def test_init_rejects_invalid_configuration(self):
        valid = {
            "rp_id": "example.com",
            "origin": ["https://example.com"],
            "rp_name": "Example",
        }

        invalid_cases = (
            {"rp_id": ""},
            {"rp_name": ""},
            {"origin": []},
            {"timeout": True},
            {"timeout": 1000},
            {"attestation": "none"},
            {"require_user_presence": 1},
            {"authenticator_selection": object()},
            {"supported_pub_key_algs": []},
            {"supported_pub_key_algs": [1]},
            {"hints": [1]},
            {"pem_root_certs_bytes_by_fmt": {AttestationFormat.PACKED: ["not bytes"]}},
        )

        for overrides in invalid_cases:
            with self.subTest(overrides=overrides):
                kwargs = valid | overrides
                with self.assertRaises(InvalidArgument):
                    WebAuthnManager(**kwargs)

    def test_init_rejects_non_iterable_configuration_values(self):
        valid = {
            "rp_id": "example.com",
            "origin": ["https://example.com"],
            "rp_name": "Example",
        }

        with self.assertRaises(InvalidArgument):
            WebAuthnManager(**(valid | {"supported_pub_key_algs": None}))
        with self.assertRaises(InvalidArgument):
            WebAuthnManager(**(valid | {"pem_root_certs_bytes_by_fmt": []}))

    def test_finalize_binds_fixed_credential_model_and_preserves_store(self):
        challenge_store = WebAuthnChallengeStoreLocMem()
        manager = WebAuthnManager(
            rp_id="example.com",
            origin="https://example.com",
            rp_name="Example",
            challenge_store=challenge_store,
        )

        manager._finalize()

        from ....junkit.auth.models import WebAuthnCredential

        self.assertIs(manager.challenge_store, challenge_store)
        self.assertIsNotNone(manager.challenge_fernet)
        self.assertIs(manager.credential_model, WebAuthnCredential)
        self.assertTrue(manager._finalized)
        with self.assertRaises(AttributeError):
            manager.rp_id = "other.example"
        with self.assertRaises(RuntimeError):
            manager._finalize()

    def test_init_rejects_invalid_store(self):
        with self.assertRaises(InvalidArgument):
            WebAuthnManager(
                rp_id="example.com",
                origin="https://example.com",
                rp_name="Example",
                challenge_store=object(),
            )

    @patch.object(managers, "generate_authentication_options")
    def test_authentication_options_without_user_id_uses_empty_allow_credentials(self, generate):
        manager = self.create_manager()
        options = MagicMock(challenge=b"authentication-challenge")
        generate.return_value = options

        result = manager.generate_authentication_options(
            session_id="session-1",
            ceremony_id="login",
        )

        self.assertIs(result, options)
        self.assertIsNone(generate.call_args.kwargs["allow_credentials"])
        stored = self.challenge_store.store_challenge_mock.call_args.kwargs["challenge"]
        self.assertEqual(
            stored,
            WebAuthnChallenge(
                b"authentication-challenge",
                WebAuthnCeremonyType.AUTHENTICATION,
                user_id=None,
            ),
        )

    def test_authentication_options_reject_user_without_active_credentials(self):
        manager = self.create_manager()
        query = MagicMock()
        query.only.return_value = []

        with (
            patch.object(manager.credential_model.objects, "filter", return_value=query),
            self.assertRaises(BadUser),
        ):
            manager.generate_authentication_options(
                session_id="session-1",
                ceremony_id="login",
                user_id="missing-user",
            )

    def test_authentication_response_rejects_missing_challenge(self):
        manager = self.create_manager()
        self.challenge_store.pop_challenge_mock.return_value = None

        with self.assertRaises(BadSession):
            manager.verify_authentication_response(
                credential=MagicMock(spec=AuthenticationCredential),
                session_id="session-1",
                ceremony_id="login",
            )

    @patch.object(managers, "verify_registration_response")
    def test_registration_response_rejects_invalid_signature(self, verify):
        manager = self.create_manager()
        self.challenge_store.pop_challenge_mock.return_value = WebAuthnChallenge(
            b"registration-challenge",
            WebAuthnCeremonyType.REGISTRATION,
            user_id="user-1",
        )
        response = MagicMock(spec=RegistrationCredential)
        response.response = MagicMock(spec=AuthenticatorAttestationResponse)
        response.response.transports = []
        verify.side_effect = InvalidRegistrationResponse("invalid signature")

        with self.assertRaises(BadResponse):
            manager.verify_registration_response(
                credential=response,
                session_id="session-1",
                ceremony_id="register",
            )
        self.assertEqual(verify.call_args.kwargs["expected_rp_id"], manager.rp_id)
        self.assertEqual(
            verify.call_args.kwargs["supported_pub_key_algs"],
            list(manager.supported_pub_key_algs),
        )
        self.assertTrue(verify.call_args.kwargs["require_user_presence"])
        self.assertTrue(verify.call_args.kwargs["require_user_verification"])

    @patch.object(managers, "generate_authentication_options")
    def test_generate_authentication_options_queries_model_and_stores_challenge(self, generate):
        manager = self.create_manager()
        descriptor = MagicMock()
        query = MagicMock()
        query.only.return_value = [MagicMock(credential_descriptor=descriptor)]
        options = MagicMock(challenge=b"authentication-challenge")
        generate.return_value = options

        with patch.object(manager.credential_model.objects, "filter", return_value=query) as filter_query:
            result = manager.generate_authentication_options(
                session_id="session-1",
                ceremony_id="login",
                user_id=123,
            )

        self.assertIs(result, options)
        filter_query.assert_called_once_with(
            user_id="123",
            user__is_active=True,
            is_active=True,
        )
        generate.assert_called_once()
        self.challenge_store.store_challenge_mock.assert_called_once()
        stored = self.challenge_store.store_challenge_mock.call_args.kwargs
        self.assertEqual(
            stored["challenge"],
            WebAuthnChallenge(
                b"authentication-challenge",
                WebAuthnCeremonyType.AUTHENTICATION,
                user_id="123",
            ),
        )
        self.assertEqual(stored["expiry"], manager.timeout)
        self.assertIs(stored["fernet"], manager.challenge_fernet)

    @patch.object(managers, "generate_authentication_options")
    def test_authentication_options_use_manager_configuration(self, generate):
        manager = self.create_manager(
            timeout=45_000,
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.DISCOURAGED,
            ),
        )
        generate.return_value = MagicMock(challenge=b"authentication-challenge")

        manager.generate_authentication_options(
            session_id="session-1",
            ceremony_id="login",
        )
        self.assertEqual(generate.call_args.kwargs["rp_id"], manager.rp_id)
        self.assertEqual(generate.call_args.kwargs["timeout"], 45_000)
        self.assertEqual(
            generate.call_args.kwargs["user_verification"],
            UserVerificationRequirement.DISCOURAGED,
        )
        self.assertEqual(self.challenge_store.store_challenge_mock.call_args.kwargs["expiry"], 45_000)

    def test_authentication_methods_reject_invalid_arguments(self):
        manager = self.create_manager()
        for kwargs in (
            {"session_id": "", "ceremony_id": "login"},
            {"session_id": 1, "ceremony_id": "login"},
            {"session_id": "session-1", "ceremony_id": ""},
            {"session_id": "session-1", "ceremony_id": 1},
            {"session_id": "session-1", "ceremony_id": "login", "user_id": ""},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                manager.generate_authentication_options(**kwargs)

        for kwargs in (
            {"session_id": "", "ceremony_id": "login"},
            {"session_id": "session-1", "ceremony_id": ""},
            {"session_id": "session-1", "ceremony_id": "login", "user_id": ""},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                manager.verify_authentication_response(
                    credential=MagicMock(spec=AuthenticationCredential),
                    **kwargs,
                )

    @patch.object(managers, "verify_authentication_response")
    def test_verify_authentication_response_uses_model_and_returns_credential(self, verify):
        manager = self.create_manager(
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        challenge = WebAuthnChallenge(
            b"authentication-challenge",
            WebAuthnCeremonyType.AUTHENTICATION,
            user_id="1",
        )
        self.challenge_store.pop_challenge_mock.return_value = challenge
        response = MagicMock(spec=AuthenticationCredential)
        response.raw_id = b"credential-id"
        credential = MagicMock()
        credential.user_id = "1"
        credential.pk = 1
        credential.credential_public_key = b"public-key"
        credential.sign_count = 0
        query = MagicMock()
        query.first.return_value = credential
        verified = MagicMock()
        verified.new_sign_count = 0
        verify.return_value = verified
        update_query = MagicMock()
        update_query.update.return_value = 1

        with (
            patch.object(manager.credential_model.objects, "select_related", return_value=MagicMock(
                filter=MagicMock(return_value=query)
            )),
            patch.object(manager.credential_model.objects, "filter", return_value=update_query),
            patch.object(managers.transaction, "atomic", return_value=nullcontext()),
        ):
            result = manager.verify_authentication_response(
                credential=response,
                session_id="session-1",
                ceremony_id="login",
                user_id="1",
            )

        self.assertEqual(result, credential)
        update_query.update.assert_called_once()
        self.assertIsNotNone(credential.last_used_at)
        verify.assert_called_once()
        self.assertEqual(verify.call_args.kwargs["credential"], response)
        self.assertEqual(verify.call_args.kwargs["expected_rp_id"], "example.com")
        self.assertTrue(verify.call_args.kwargs["require_user_verification"])

    @patch.object(managers, "verify_authentication_response")
    def test_verify_authentication_response_rejects_counter_changed_before_lock(self, verify):
        manager = self.create_manager(verify_sign_count=True)
        self.challenge_store.pop_challenge_mock.return_value = WebAuthnChallenge(
            b"authentication-challenge",
            WebAuthnCeremonyType.AUTHENTICATION,
            user_id="1",
        )
        response = MagicMock(spec=AuthenticationCredential)
        response.raw_id = b"credential-id"
        credential = MagicMock()
        credential.user_id = "1"
        credential.pk = 1
        credential.credential_public_key = b"public-key"
        credential.sign_count = 1
        verify.return_value = MagicMock(new_sign_count=2)
        initial_query = MagicMock()
        initial_query.filter.return_value.first.return_value = credential
        update_query = MagicMock()
        update_query.update.return_value = 0

        with (
            patch.object(
                manager.credential_model.objects,
                "select_related",
                return_value=initial_query,
            ),
            patch.object(manager.credential_model.objects, "filter", return_value=update_query),
            patch.object(managers.transaction, "atomic", return_value=nullcontext()),
        ):
            with self.assertRaises(BadResponse):
                manager.verify_authentication_response(
                    credential=response,
                    session_id="session-1",
                    ceremony_id="login",
                    user_id="1",
                )

        update_query.update.assert_called_once()

    @patch.object(managers, "generate_registration_options")
    def test_registration_options_use_manager_configuration(self, generate):
        manager_selection = AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.DISCOURAGED,
        )
        manager = self.create_manager(
            attestation=AttestationConveyancePreference.DIRECT,
            authenticator_selection=manager_selection,
            supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],
            hints=[PublicKeyCredentialHint.CLIENT_DEVICE],
            timeout=45_000,
        )
        query = MagicMock()
        query.only.return_value = []
        generate.return_value = MagicMock(challenge=b"registration-challenge")

        with patch.object(manager.credential_model.objects, "filter", return_value=query):
            manager.generate_registration_options(
                user_name="alice",
                user_display_name="Alice",
                session_id="session-1",
                ceremony_id="register",
                user_id="user-1",
            )

        default_args = generate.call_args.kwargs
        self.assertEqual(default_args["rp_id"], manager.rp_id)
        self.assertEqual(default_args["rp_name"], manager.rp_name)
        self.assertEqual(default_args["timeout"], 45_000)
        self.assertEqual(default_args["attestation"], AttestationConveyancePreference.DIRECT)
        self.assertEqual(default_args["authenticator_selection"], manager_selection)
        self.assertIsNot(default_args["authenticator_selection"], manager_selection)
        self.assertEqual(
            default_args["supported_pub_key_algs"],
            [COSEAlgorithmIdentifier.ECDSA_SHA_256],
        )
        self.assertEqual(default_args["hints"], [PublicKeyCredentialHint.CLIENT_DEVICE])

    def test_registration_methods_reject_invalid_arguments(self):
        manager = self.create_manager()
        base_generation_args = {
            "user_name": "alice",
            "user_display_name": "Alice",
            "session_id": "session-1",
            "ceremony_id": "register",
            "user_id": "user-1",
        }
        invalid_generation_args = (
            {"user_name": ""},
            {"user_display_name": ""},
            {"session_id": ""},
            {"ceremony_id": ""},
            {"user_id": ""},
            {"other_info": ""},
        )
        for overrides in invalid_generation_args:
            with self.subTest(overrides=overrides), self.assertRaises(InvalidArgument):
                manager.generate_registration_options(**(base_generation_args | overrides))

        invalid_verification_args = (
            {"session_id": ""},
            {"ceremony_id": ""},
            {"activate_credential": 1},
        )
        for overrides in invalid_verification_args:
            kwargs = {
                "session_id": "session-1",
                "ceremony_id": "register",
            } | overrides
            with self.subTest(overrides=overrides), self.assertRaises(InvalidArgument):
                manager.verify_registration_response(
                    credential=MagicMock(spec=RegistrationCredential),
                    **kwargs,
                )

    @patch.object(managers, "verify_registration_response")
    @patch.object(managers, "generate_registration_options")
    def test_registration_generation_and_verification_persist_model(
        self,
        generate,
        verify,
    ):
        manager = self.create_manager(
            supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],
            pem_root_certs_bytes_by_fmt={AttestationFormat.PACKED: [b"certificate"]},
            require_user_presence=False,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        generate.return_value = MagicMock(challenge=b"registration-challenge")

        query = MagicMock()
        query.only.return_value = []
        with patch.object(manager.credential_model.objects, "filter", return_value=query):
            options = manager.generate_registration_options(
                user_name="alice",
                user_display_name="Alice",
                session_id="session-1",
                ceremony_id="register",
                user_id=123,
                other_info=456,
            )

        self.assertIs(options, generate.return_value)
        selection = generate.call_args.kwargs["authenticator_selection"]
        self.assertEqual(selection.resident_key, ResidentKeyRequirement.REQUIRED)
        self.assertEqual(selection.user_verification, UserVerificationRequirement.REQUIRED)
        stored_challenge = self.challenge_store.store_challenge_mock.call_args.kwargs["challenge"]
        self.assertEqual(stored_challenge, WebAuthnChallenge(
            b"registration-challenge",
            WebAuthnCeremonyType.REGISTRATION,
            user_id="123",
            other_info="456",
        ))

        self.challenge_store.pop_challenge_mock.return_value = stored_challenge
        response = MagicMock(spec=RegistrationCredential)
        response.response = MagicMock(spec=AuthenticatorAttestationResponse)
        response.response.transports = [AuthenticatorTransport.INTERNAL]
        verified = MagicMock(spec=VerifiedRegistration)
        verified.credential_id = b"credential-id"
        verified.credential_public_key = b"public-key"
        verified.sign_count = 0
        verified.aaguid = "00000000-0000-0000-0000-000000000000"
        verified.fmt = "none"
        verified.credential_type = PublicKeyCredentialType.PUBLIC_KEY.value
        verified.user_verified = True
        verified.attestation_object = b"attestation"
        verified.credential_device_type = CredentialDeviceType.SINGLE_DEVICE.value
        verified.credential_backed_up = False
        verify.return_value = verified

        with (
            patch.object(manager.credential_model, "save") as save,
            patch.object(managers.transaction, "atomic", return_value=nullcontext()),
        ):
            result = manager.verify_registration_response(
                credential=response,
                session_id="session-1",
                ceremony_id="register",
                activate_credential=True,
            )

        credential = result
        self.assertEqual(credential.credential_id, b"credential-id")
        self.assertEqual(credential.user_id, "123")
        self.assertEqual(credential.authenticator_transports, [AuthenticatorTransport.INTERNAL.value])
        self.assertTrue(credential.is_active)
        save.assert_called_once_with(force_insert=True)
        verify.assert_called_once()
        verify_args = verify.call_args.kwargs
        self.assertEqual(verify_args["credential"], response)
        self.assertEqual(verify_args["expected_rp_id"], "example.com")
        self.assertEqual(verify_args["supported_pub_key_algs"], [COSEAlgorithmIdentifier.ECDSA_SHA_256])
        self.assertEqual(
            verify_args["pem_root_certs_bytes_by_fmt"],
            {AttestationFormat.PACKED: [b"certificate"]},
        )
        self.assertFalse(verify_args["require_user_presence"])
        self.assertTrue(verify_args["require_user_verification"])

    def test_init_rejects_malformed_and_duplicate_origins(self):
        base = {
            "rp_id": "example.com",
            "rp_name": "Example",
        }
        invalid_origins = (
            "",
            [""],
            "ftp://example.com",
            "https://example.com/path",
            "https://example.com?query=1",
            "https://user:pass@example.com",
            ["https://example.com", "https://example.com"],
        )
        for origin in invalid_origins:
            with self.subTest(origin=origin), self.assertRaises(InvalidArgument):
                WebAuthnManager(origin=origin, **base)

    def test_verify_rejects_mismatched_ceremony_type(self):
        manager = self.create_manager()

        self.challenge_store.pop_challenge_mock.return_value = WebAuthnChallenge(
            b"challenge",
            WebAuthnCeremonyType.REGISTRATION,
            user_id="1",
        )
        with self.assertRaises(BadSession):
            manager.verify_authentication_response(
                credential=MagicMock(spec=AuthenticationCredential),
                session_id="session-1",
                ceremony_id="ceremony-1",
                user_id="1",
            )

        self.challenge_store.pop_challenge_mock.return_value = WebAuthnChallenge(
            b"challenge",
            WebAuthnCeremonyType.AUTHENTICATION,
            user_id="1",
        )
        with self.assertRaises(BadSession):
            manager.verify_registration_response(
                credential=MagicMock(spec=RegistrationCredential),
                session_id="session-1",
                ceremony_id="ceremony-1",
            )

    @patch.object(managers, "verify_registration_response")
    @patch.object(WebAuthnManager, "create_credential")
    def test_registration_verification_allows_challenge_without_user_id(
        self,
        create_credential,
        verify,
    ):
        manager = self.create_manager()
        challenge = WebAuthnChallenge(
            b"challenge",
            WebAuthnCeremonyType.REGISTRATION,
            user_id=None,
        )
        self.challenge_store.pop_challenge_mock.return_value = challenge
        response = MagicMock(spec=RegistrationCredential)
        credential = MagicMock()
        create_credential.return_value = credential

        with patch.object(managers.transaction, "atomic", return_value=nullcontext()):
            result = manager.verify_registration_response(
                credential=response,
                session_id="session-1",
                ceremony_id="register",
            )

        self.assertIs(result, credential)
        verify.assert_called_once()
        self.assertEqual(verify.call_args.kwargs["expected_challenge"], challenge.challenge)
        create_credential.assert_called_once_with(challenge, response, verify.return_value, False)

    @patch.object(managers, "generate_authentication_options")
    def test_generate_authentication_options_allows_per_ceremony_overrides(self, generate):
        manager = self.create_manager(
            timeout=60000,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        generate.return_value = MagicMock(challenge=b"auth-challenge")

        manager.generate_authentication_options(
            session_id="session-1",
            ceremony_id="login",
            timeout=45000,
            user_verification=UserVerificationRequirement.DISCOURAGED,
        )

        kwargs = generate.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 45000)
        self.assertEqual(kwargs["user_verification"], UserVerificationRequirement.DISCOURAGED)
        self.assertEqual(self.challenge_store.store_challenge_mock.call_args.kwargs["expiry"], 45000)

    def test_generate_authentication_options_rejects_invalid_overrides_without_storing(self):
        manager = self.create_manager()

        for kwargs in (
            {"timeout": 1000},
            {"user_verification": "required"},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                manager.generate_authentication_options(
                    session_id="session-1",
                    ceremony_id="login",
                    **kwargs,
                )

        self.challenge_store.store_challenge_mock.assert_not_called()

    @patch.object(managers, "verify_authentication_response")
    def test_verify_authentication_response_allows_per_ceremony_overrides(self, verify):
        manager = self.create_manager(
            verify_sign_count=True,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        credential_db = MagicMock()
        credential_db.pk = 10
        credential_db.user_id = "123"
        credential_db.credential_public_key = b"public-key"
        credential_db.sign_count = 7
        credential_db.last_used_at = None

        query = MagicMock()
        query.first.return_value = credential_db
        update_qs = MagicMock()
        update_qs.update.return_value = 1

        self.challenge_store.pop_challenge_mock.return_value = WebAuthnChallenge(
            b"challenge",
            WebAuthnCeremonyType.AUTHENTICATION,
            user_id="123",
        )
        verify.return_value = MagicMock(new_sign_count=9)

        with (
            patch.object(manager.credential_model.objects, "select_related", return_value=MagicMock(
                filter=MagicMock(return_value=query)
            )),
            patch.object(manager.credential_model.objects, "filter", return_value=update_qs),
            patch.object(managers.transaction, "atomic", return_value=nullcontext()),
        ):
            result = manager.verify_authentication_response(
                credential=MagicMock(spec=AuthenticationCredential, raw_id=b"cred-id"),
                session_id="session-1",
                ceremony_id="login",
                user_id="123",
                user_verification=UserVerificationRequirement.DISCOURAGED,
                verify_sign_count=False,
            )

        self.assertIs(result, credential_db)
        verify_kwargs = verify.call_args.kwargs
        self.assertEqual(verify_kwargs["credential_current_sign_count"], -1)
        self.assertFalse(verify_kwargs["require_user_verification"])
        self.assertEqual(credential_db.sign_count, 7)

    def test_verify_authentication_response_rejects_invalid_overrides_before_pop(self):
        manager = self.create_manager()

        for kwargs in (
            {"user_verification": "required"},
            {"verify_sign_count": 1},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                manager.verify_authentication_response(
                    credential=MagicMock(spec=AuthenticationCredential),
                    session_id="session-1",
                    ceremony_id="login",
                    **kwargs,
                )

        self.challenge_store.pop_challenge_mock.assert_not_called()

    @patch.object(managers, "generate_registration_options")
    def test_generate_registration_options_allows_per_ceremony_overrides(self, generate):
        manager = self.create_manager(
            timeout=60000,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],
            hints=[PublicKeyCredentialHint.SECURITY_KEY],
        )
        generate.return_value = MagicMock(challenge=b"reg-challenge")

        manager.generate_registration_options(
            user_name="alice",
            user_display_name="Alice",
            session_id="session-1",
            ceremony_id="register",
            timeout=30000,
            attestation=AttestationConveyancePreference.DIRECT,
            authenticator_selection=AuthenticatorSelectionCriteria(resident_key=None, user_verification=None),
            supported_pub_key_algs=[COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256],
            hints=(),
        )

        kwargs = generate.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 30000)
        self.assertEqual(kwargs["attestation"], AttestationConveyancePreference.DIRECT)
        self.assertEqual(kwargs["authenticator_selection"].resident_key, ResidentKeyRequirement.PREFERRED)
        self.assertEqual(kwargs["authenticator_selection"].user_verification, UserVerificationRequirement.REQUIRED)
        self.assertEqual(kwargs["supported_pub_key_algs"], [COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256])
        self.assertEqual(kwargs["hints"], [])
        self.assertEqual(self.challenge_store.store_challenge_mock.call_args.kwargs["expiry"], 30000)

    def test_generate_registration_options_rejects_invalid_overrides_without_storing(self):
        manager = self.create_manager()

        for kwargs in (
            {"timeout": 1000},
            {"attestation": "direct"},
            {"authenticator_selection": "invalid"},
            {"supported_pub_key_algs": []},
            {"hints": ["invalid"]},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                manager.generate_registration_options(
                    user_name="alice",
                    user_display_name="Alice",
                    session_id="session-1",
                    ceremony_id="register",
                    **kwargs,
                )

        self.challenge_store.store_challenge_mock.assert_not_called()

    @patch.object(managers, "verify_registration_response")
    @patch.object(WebAuthnManager, "create_credential")
    def test_verify_registration_response_allows_per_ceremony_overrides(self, create_credential, verify):
        manager = self.create_manager(
            require_user_presence=True,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],
            pem_root_certs_bytes_by_fmt=None,
        )
        self.challenge_store.pop_challenge_mock.return_value = WebAuthnChallenge(
            b"challenge",
            WebAuthnCeremonyType.REGISTRATION,
            user_id="1",
        )
        create_credential.return_value = MagicMock()

        with patch.object(managers.transaction, "atomic", return_value=nullcontext()):
            manager.verify_registration_response(
                credential=MagicMock(spec=RegistrationCredential),
                session_id="session-1",
                ceremony_id="register",
                user_verification=UserVerificationRequirement.PREFERRED,
                require_user_presence=False,
                supported_pub_key_algs=[COSEAlgorithmIdentifier.EDDSA],
                pem_root_certs_bytes_by_fmt={AttestationFormat.PACKED: [b"cert"]},
            )

        verify_kwargs = verify.call_args.kwargs
        self.assertFalse(verify_kwargs["require_user_presence"])
        self.assertFalse(verify_kwargs["require_user_verification"])
        self.assertEqual(verify_kwargs["supported_pub_key_algs"], [COSEAlgorithmIdentifier.EDDSA])
        self.assertEqual(verify_kwargs["pem_root_certs_bytes_by_fmt"], {AttestationFormat.PACKED: [b"cert"]})

    def test_verify_registration_response_rejects_invalid_overrides_before_pop(self):
        manager = self.create_manager()

        for kwargs in (
            {"user_verification": "required"},
            {"require_user_presence": 1},
            {"supported_pub_key_algs": []},
            {"pem_root_certs_bytes_by_fmt": {"packed": [b"cert"]}},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(InvalidArgument):
                manager.verify_registration_response(
                    credential=MagicMock(spec=RegistrationCredential),
                    session_id="session-1",
                    ceremony_id="register",
                    **kwargs,
                )

        self.challenge_store.pop_challenge_mock.assert_not_called()
