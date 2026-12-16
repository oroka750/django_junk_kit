from django.utils import timezone
from django.contrib.auth import get_user_model
from django.test import TestCase
from unittest.mock import MagicMock, patch
from webauthn.helpers.structs import (
    AuthenticationCredential,
    AuthenticatorAttestationResponse,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialType,
    RegistrationCredential,
)
from webauthn.registration.verify_registration_response import VerifiedRegistration

from ....junkit.auth.core import managers
from ....junkit.auth.core.managers import WebAuthnManager
from ....junkit.auth.core.stores import WebAuthnChallengeStoreLocMem
from ....junkit.auth.models import WebAuthnCredential

User = get_user_model()


class WebAuthnManagerORMTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="alice", password="test")
        self.manager = WebAuthnManager(
            rp_id="example.com",
            origin="https://example.com",
            rp_name="Example",
            challenge_store=WebAuthnChallengeStoreLocMem(),
        )
        self.manager._finalize()

    @patch.object(managers, "verify_registration_response")
    def test_registration_verification_saves_model_directly(self, verify):
        credentials = MagicMock()
        credentials.only.return_value = []
        with patch.object(self.manager.credential_model.objects, "filter", return_value=credentials):
            options = self.manager.generate_registration_options(
                user_name="alice",
                user_display_name="Alice",
                session_id="session-1",
                ceremony_id="register",
                user_id=self.user.pk,
            )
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

        response = MagicMock(spec=RegistrationCredential)
        response.response = MagicMock(spec=AuthenticatorAttestationResponse)
        response.response.transports = [AuthenticatorTransport.INTERNAL]

        result = self.manager.verify_registration_response(
            credential=response,
            session_id="session-1",
            ceremony_id="register",
            activate_credential=True,
        )

        credential = result
        self.assertIsInstance(credential, WebAuthnCredential)
        credential = WebAuthnCredential.objects.get(credential_id=b"credential-id")
        self.assertEqual(credential.user, self.user)
        self.assertTrue(credential.is_active)
        self.assertEqual(credential.slot, 1)
        self.assertEqual(credential.authenticator_transports, ["internal"])
        self.assertIsNone(credential.last_used_at)
        verify.assert_called_once()
        self.assertTrue(options.challenge)

    @patch.object(managers, "verify_authentication_response")
    def test_authentication_verification_updates_counter_through_orm(self, verify):
        credential = WebAuthnCredential.objects.create(
            user=self.user,
            credential_id=b"authentication-credential",
            credential_public_key=b"public-key",
            sign_count=2,
            aaguid="00000000-0000-0000-0000-000000000000",
            fmt="none",
            credential_type="public-key",
            user_verified=True,
            attestation_object=b"attestation",
            credential_device_type="single_device",
            credential_backed_up=False,
            authenticator_transports=["internal"],
            is_active=True,
        )
        manager = WebAuthnManager(
            rp_id="example.com",
            origin="https://example.com",
            rp_name="Example",
            verify_sign_count=True,
            challenge_store=WebAuthnChallengeStoreLocMem(),
        )
        manager._finalize()
        manager.generate_authentication_options(
            session_id="session-1",
            ceremony_id="login",
            user_id=self.user.pk,
        )
        verify.return_value = MagicMock(new_sign_count=3)
        response = MagicMock(spec=AuthenticationCredential)
        response.raw_id = credential.credential_id

        authenticated_credential = manager.verify_authentication_response(
            credential=response,
            session_id="session-1",
            ceremony_id="login",
            user_id=self.user.pk,
        )

        credential.refresh_from_db()
        self.assertEqual(credential.sign_count, 3)
        self.assertEqual(authenticated_credential.pk, credential.pk)
        self.assertIsNotNone(authenticated_credential.last_used_at)
        self.assertLessEqual(authenticated_credential.last_used_at, timezone.now())
        verify.assert_called_once()
        self.assertEqual(verify.call_args.kwargs["credential"], response)
        self.assertEqual(verify.call_args.kwargs["expected_rp_id"], manager.rp_id)
        self.assertTrue(verify.call_args.kwargs["require_user_verification"])
