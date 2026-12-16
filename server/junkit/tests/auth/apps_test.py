from django.conf import settings as django_settings
from django.test import SimpleTestCase

from ...junkit.auth.core.stores import WebAuthnChallengeStoreLocMem


class AuthConfigTests(SimpleTestCase):
    def test_ready_finalizes_manager_with_constructor_configured_store(self):
        manager = django_settings.WA_MANAGER

        self.assertTrue(manager._finalized)
        self.assertIsInstance(manager.challenge_store, WebAuthnChallengeStoreLocMem)
        self.assertIsNotNone(manager.challenge_fernet)
