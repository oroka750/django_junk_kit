from unittest.mock import MagicMock, PropertyMock, patch

from django.test import SimpleTestCase

from ...junkit.auth.backends import WebAuthnBackend
from ...junkit.auth.helpers.exceptions import BadSession


class WebAuthnBackendTests(SimpleTestCase):
    def setUp(self):
        self.backend = WebAuthnBackend()
        self.manager = MagicMock()
        self.request = MagicMock()
        self.request.session.session_key = "session-1"

    def test_authenticate_returns_user_from_credential_model(self):
        user = MagicMock(is_active=True)
        credential = MagicMock(user=user)
        self.manager.verify_authentication_response.return_value = credential

        with patch.object(WebAuthnBackend, "webauthn_manager", new_callable=PropertyMock) as manager:
            manager.return_value = self.manager
            result = self.backend.authenticate(
                self.request,
                wa_credential="response",
                wa_ceremony_id="login",
            )

        self.assertIs(result, user)

    def test_authenticate_returns_none_for_bad_session(self):
        self.manager.verify_authentication_response.side_effect = BadSession()

        with patch.object(WebAuthnBackend, "webauthn_manager", new_callable=PropertyMock) as manager:
            manager.return_value = self.manager
            result = self.backend.authenticate(
                self.request,
                wa_credential="response",
                wa_ceremony_id="login",
            )

        self.assertIsNone(result)
