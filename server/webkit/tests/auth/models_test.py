from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.test import TestCase

from ...webkit.auth.models import MAX_SLOT, WebAuthnCredential

User = get_user_model()


class WebAuthnCredentialTests(TestCase):
    def setUp(self):
        self.user = User.objects.create_user(username="webauthn-user", password="test")

    def make_credential(self, index):
        return WebAuthnCredential(
            user=self.user,
            credential_id=f"credential-{index}".encode(),
            credential_public_key=b"public-key",
            sign_count=0,
            aaguid="00000000-0000-0000-0000-000000000000",
            fmt="none",
            credential_type="public-key",
            user_verified=True,
            attestation_object=b"attestation",
            credential_device_type="single_device",
            credential_backed_up=False,
            authenticator_transports=["internal"],
        )

    def test_save_assigns_first_available_slot_and_descriptor(self):
        credential = self.make_credential(1)
        credential.save()

        self.assertEqual(credential.slot, 1)
        self.assertEqual(credential.credential_descriptor.id, b"credential-1")
        self.assertEqual(credential.credential_descriptor.transports[0].value, "internal")

    def test_save_rejects_credential_limit(self):
        for index in range(1, MAX_SLOT + 1):
            self.make_credential(index).save()

        with self.assertRaises(ValidationError):
            self.make_credential(MAX_SLOT + 1).save()
