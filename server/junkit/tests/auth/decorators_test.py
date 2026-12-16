from types import SimpleNamespace
import json
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import AnonymousUser
from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase
from webauthn.helpers.structs import AuthenticationCredential

from ...junkit.auth.core.managers import WebAuthnManager
from ...junkit.auth.decorators import require_authentication
from ...junkit.auth.helpers.exceptions import InvalidArgument


class RequireAuthenticationTests(SimpleTestCase):
    def setUp(self):
        self.factory = RequestFactory()
        self.session = SimpleNamespace(session_key="session-1", cycle_key=MagicMock())
        self.view = MagicMock(return_value=HttpResponse("ok"))

    def make_request(self, user=None, headers=None):
        request = self.factory.get("/protected/", headers=headers or {})
        request.session = self.session
        request.user = user or AnonymousUser()
        return request

    @patch("server.junkit.junkit.auth.decorators.options_to_json", return_value='{"challenge":"test"}')
    @patch.object(WebAuthnManager, "generate_authentication_options")
    def test_missing_response_returns_step_up_options(self, generate, _options_json):
        protected = require_authentication("test:read")(self.view)
        request = self.make_request()

        response = protected(request)

        self.assertEqual(response.status_code, 403)
        self.assertEqual(json.loads(response.content), {"error": "authentication required"})
        self.assertEqual(response["X-Webauthn-Options"], '{"challenge":"test"}')
        self.assertIn("no-store", response["Cache-Control"])
        generate.assert_called_once_with(
            session_id="session-1",
            ceremony_id="test:read",
            user_id=None,
        )
        self.view.assert_not_called()

    @patch("server.junkit.junkit.auth.decorators.authenticate", return_value=None)
    def test_invalid_response_is_rejected(self, authenticate):
        protected = require_authentication("test:write")(self.view)
        request = self.make_request(headers={"X-Webauthn-Response": "invalid"})

        response = protected(request)

        self.assertEqual(response.status_code, 403)
        self.assertEqual(json.loads(response.content), {"error": "authentication failed"})
        self.assertIn("no-store", response["Cache-Control"])
        authenticate.assert_called_once_with(
            request=request,
            wa_credential="invalid",
            wa_ceremony_id="test:write",
        )
        self.view.assert_not_called()

    @patch("server.junkit.junkit.auth.decorators.login")
    @patch("server.junkit.junkit.auth.decorators.authenticate")
    def test_valid_response_authenticates_user_and_runs_view(self, authenticate, login):
        user = MagicMock()
        user.wa_credential = MagicMock(spec=AuthenticationCredential)
        authenticate.return_value = user
        protected = require_authentication("test:write")(self.view)
        request = self.make_request(headers={"X-Webauthn-Response": "valid"})

        response = protected(request)

        self.assertEqual(response.status_code, 200)
        login.assert_called_once_with(request, user)
        self.assertIs(request.wa_credential, user.wa_credential)
        self.view.assert_called_once_with(request)
        self.session.cycle_key.assert_not_called()

    @patch("server.junkit.junkit.auth.decorators.authenticate")
    def test_valid_response_cycles_authenticated_session_by_default(self, authenticate):
        user = MagicMock()
        user.wa_credential = MagicMock()
        authenticate.return_value = user
        protected = require_authentication("test:write")(self.view)
        request = self.make_request(
            user=MagicMock(is_authenticated=True),
            headers={"X-Webauthn-Response": "valid"},
        )

        response = protected(request)

        self.assertEqual(response.status_code, 200)
        self.session.cycle_key.assert_called_once_with()
        self.view.assert_called_once_with(request)

    @patch("server.junkit.junkit.auth.decorators.authenticate")
    def test_cycle_key_false_preserves_authenticated_session(self, authenticate):
        user = MagicMock()
        user.wa_credential = MagicMock()
        authenticate.return_value = user
        protected = require_authentication("test:write", cycle_key=False)(self.view)
        request = self.make_request(
            user=MagicMock(is_authenticated=True),
            headers={"X-Webauthn-Response": "valid"},
        )

        response = protected(request)

        self.assertEqual(response.status_code, 200)
        self.session.cycle_key.assert_not_called()
        self.view.assert_called_once_with(request)

    def test_invalid_decorator_arguments_are_rejected(self):
        with self.assertRaises(InvalidArgument):
            require_authentication(1)
        with self.assertRaises(InvalidArgument):
            require_authentication("test:write", cycle_key=1)
