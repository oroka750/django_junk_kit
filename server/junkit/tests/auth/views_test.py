import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.middleware.csrf import get_token
from django.test import RequestFactory, TestCase, override_settings
from django.urls import path
from webauthn.helpers.structs import AuthenticationCredential, PublicKeyCredentialType

from ...junkit.auth.core.managers import WebAuthnManager
from ...junkit.auth.helpers.exceptions import BadSession
from ...junkit.auth.models import WebAuthnCredential
from ...junkit.auth.views import AddView, DeleteView, LoginView
from ...junkit.pow.core.managers import PowManager
from ...junkit.pow.core.stores import PowTokenStoreLocMem
from ...junkit.pow.helpers.structs import PowResponse

User = get_user_model()

urlpatterns = [
    path("login/", LoginView.as_view()),
    path("credentials/add/", AddView.as_view()),
    path("credentials/delete/", DeleteView.as_view()),
]


@override_settings(
    AUTHENTICATION_BACKENDS=["server.junkit.junkit.auth.backends.WebAuthnBackend"],
    MIDDLEWARE=[
        "django.contrib.sessions.middleware.SessionMiddleware",
        "django.contrib.auth.middleware.AuthenticationMiddleware",
    ],
    ROOT_URLCONF=__name__,
    SESSION_ENGINE="django.contrib.sessions.backends.signed_cookies",
)
class DefaultWebAuthnViewsTests(TestCase):
    def setUp(self):
        self.pow_manager = PowManager(
            difficulty=1,
            challenge_timein=0,
            token_store=PowTokenStoreLocMem(),
        )
        self.pow_manager._finalize()
        self.pow_settings_override = override_settings(POW_MANAGER=self.pow_manager)
        self.pow_settings_override.enable()
        self.addCleanup(self.pow_settings_override.disable)

        self.pow_verify_patch = patch.object(
            PowManager,
            "verify_response",
            return_value=self.pow_manager.token_grant,
        )
        self.pow_verify_patch.start()
        self.addCleanup(self.pow_verify_patch.stop)

        self.alice = User.objects.create_user(username="alice")
        self.bob = User.objects.create_user(username="bob")
        self.alice_old = self.create_credential(self.alice, b"alice-old")
        self.alice_new = self.create_credential(self.alice, b"alice-new")
        self.bob_credential = self.create_credential(self.bob, b"bob-credential")
        WebAuthnCredential.objects.filter(pk=self.alice_old.pk).update(
            created_at=datetime(2020, 1, 1, tzinfo=timezone.utc),
        )
        WebAuthnCredential.objects.filter(pk=self.alice_new.pk).update(
            created_at=datetime(2021, 1, 1, tzinfo=timezone.utc),
        )
        WebAuthnCredential.objects.filter(pk=self.bob_credential.pk).update(
            created_at=datetime(2022, 1, 1, tzinfo=timezone.utc),
        )
        self.alice_old.refresh_from_db()
        self.alice_new.refresh_from_db()
        self.bob_credential.refresh_from_db()

    def create_credential(self, user, credential_id):
        return WebAuthnCredential.objects.create(
            user=user,
            credential_id=credential_id,
            credential_public_key=b"public-key",
            sign_count=0,
            aaguid="00000000-0000-0000-0000-000000000000",
            fmt="none",
            credential_type=PublicKeyCredentialType.PUBLIC_KEY.value,
            user_verified=True,
            attestation_object=b"attestation",
            credential_device_type="single_device",
            credential_backed_up=False,
            authenticator_transports=["internal"],
            is_active=True,
        )

    def request_headers(self, wa_response=None):
        token = get_token(RequestFactory().get("/"))
        self.client.cookies["csrftoken"] = token
        pow_response = PowResponse(
            options=self.pow_manager.generate_options(),
            nonce=b"\x01",
        )
        headers = {
            "HTTP_X_CSRFTOKEN": token,
            "HTTP_X_POW_RESPONSE": json.dumps(pow_response.to_json()),
        }
        if wa_response is not None:
            headers["HTTP_X_WEBAUTHN_RESPONSE"] = wa_response
        return headers

    def get_authentication_options(self, path, method="get", data=None):
        response = getattr(self.client, method)(
            path,
            data=data,
            content_type="application/json" if data is not None else None,
            **self.request_headers(),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "authentication required"})
        self.assertIn("X-Webauthn-Options", response.headers)
        return response

    def post_delete(self, credential_id, auth_response, authenticating_credential):
        data = json.dumps({"credential_id": credential_id})
        with patch.object(
            WebAuthnManager,
            "verify_authentication_response",
            return_value=authenticating_credential,
        ):
            return self.client.post(
                "/credentials/delete/",
                data=data,
                content_type="application/json",
                **self.request_headers(auth_response),
            )

    def test_add_get_generates_options_for_authenticated_user(self):
        self.client.force_login(self.alice)

        with (
            patch.object(WebAuthnManager, "generate_registration_options") as generate,
            patch(
                "server.junkit.junkit.auth.views.options_to_json",
                return_value='{"challenge":"registration"}',
            ),
        ):
            generate.return_value = MagicMock()
            response = self.client.get(
                "/credentials/add/",
                **self.request_headers(),
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"challenge": "registration"})
        generate.assert_called_once()
        self.assertEqual(generate.call_args.kwargs["user_id"], self.alice.pk)
        self.assertEqual(generate.call_args.kwargs["user_name"], "alice")

    def test_add_post_requires_step_up_and_saves_registered_credential(self):
        self.client.force_login(self.alice)
        self.get_authentication_options(
            "/credentials/add/",
            method="post",
            data=json.dumps({"credential": {"id": "registration-response"}}),
        )
        created_at = datetime(2025, 1, 1, tzinfo=timezone.utc)
        credential = MagicMock()
        credential.aaguid = "aaguid"
        credential.credential_id = b"new-credential"
        credential.created_at = created_at

        with (
            patch.object(
                WebAuthnManager,
                "verify_authentication_response",
                return_value=self.alice_old,
            ),
            patch.object(
                WebAuthnManager,
                "verify_registration_response",
                return_value=credential,
            ) as verify,
        ):
            response = self.client.post(
                "/credentials/add/",
                data=json.dumps({"credential": {"id": "registration-response"}}),
                content_type="application/json",
                **self.request_headers("alice-auth"),
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                "success": True,
                "credential": {
                    "aaguid": "aaguid",
                    "credential_id": "bmV3LWNyZWRlbnRpYWw",
                    "created_at": created_at.isoformat(),
                },
            },
        )
        verify.assert_called_once_with(
            credential={"id": "registration-response"},
            session_id=response.wsgi_request.session.session_key,
            ceremony_id="server.junkit.junkit.auth.views:add",
            activate_credential=True,
        )

    def test_delete_get_requires_step_up_and_lists_only_user_credentials(self):
        self.client.force_login(self.alice)
        self.get_authentication_options("/credentials/delete/")

        with patch.object(
            WebAuthnManager,
            "verify_authentication_response",
            return_value=self.alice_old,
        ):
            response = self.client.get(
                "/credentials/delete/",
                **self.request_headers("alice-auth"),
            )

        self.assertEqual(response.status_code, 200)
        credentials = response.json()["credentials"]
        self.assertEqual(
            {item["credential_id"] for item in credentials},
            {"YWxpY2Utb2xk", "YWxpY2UtbmV3"},
        )
        by_id = {item["credential_id"]: item for item in credentials}
        self.assertFalse(by_id["YWxpY2Utb2xk"]["deletable"])
        self.assertTrue(by_id["YWxpY2UtbmV3"]["deletable"])

    def test_alice_session_rejects_bobs_authentication_credential(self):
        self.client.force_login(self.alice)
        self.get_authentication_options(
            "/credentials/delete/",
            method="post",
            data=json.dumps({"credential_id": "YWxpY2UtbmV3"}),
        )

        with patch(
            "server.junkit.junkit.auth.core.managers.parse_authentication_credential_json",
            return_value=MagicMock(
                spec=AuthenticationCredential,
                raw_id=self.bob_credential.credential_id,
            ),
        ):
            response = self.client.post(
                "/credentials/delete/",
                data=json.dumps({"credential_id": "YWxpY2UtbmV3"}),
                content_type="application/json",
                **self.request_headers("bob-auth"),
            )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "authentication failed"})
        self.assertTrue(WebAuthnCredential.objects.filter(pk=self.bob_credential.pk).exists())
        self.assertTrue(WebAuthnCredential.objects.filter(pk=self.alice_new.pk).exists())

    def test_delete_rejects_other_users_credential_after_alice_step_up(self):
        self.client.force_login(self.alice)
        self.get_authentication_options(
            "/credentials/delete/",
            method="post",
            data=json.dumps({"credential_id": "Ym9iLWNyZWRlbnRpYWw"}),
        )

        response = self.post_delete(
            "Ym9iLWNyZWRlbnRpYWw",
            "alice-auth",
            self.alice_old,
        )

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json(), {"error": "Credential not found."})
        self.assertTrue(WebAuthnCredential.objects.filter(pk=self.bob_credential.pk).exists())

    def test_delete_allows_only_a_credential_created_earlier_than_the_authenticator(self):
        self.client.force_login(self.alice)
        self.get_authentication_options(
            "/credentials/delete/",
            method="post",
            data=json.dumps({"credential_id": "YWxpY2UtbmV3"}),
        )
        response = self.post_delete("YWxpY2UtbmV3", "alice-old-auth", self.alice_old)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"success": True, "credential_id": "YWxpY2UtbmV3"},
        )
        self.assertFalse(WebAuthnCredential.objects.filter(pk=self.alice_new.pk).exists())

    def test_delete_rejects_credential_created_before_or_at_the_authenticator(self):
        self.client.force_login(self.alice)
        self.get_authentication_options(
            "/credentials/delete/",
            method="post",
            data=json.dumps({"credential_id": "YWxpY2Utb2xk"}),
        )
        response = self.post_delete("YWxpY2Utb2xk", "alice-new-auth", self.alice_new)

        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json(),
            {"error": "A credential registered earlier is required to remove this credential."},
        )
        self.assertTrue(WebAuthnCredential.objects.filter(pk=self.alice_old.pk).exists())

    def test_add_post_rejects_invalid_json_and_registration_failures(self):
        self.client.force_login(self.alice)
        self.get_authentication_options(
            "/credentials/add/",
            method="post",
            data="{",
        )
        with patch.object(
            WebAuthnManager,
            "verify_authentication_response",
            return_value=self.alice_old,
        ):
            response = self.client.post(
                "/credentials/add/",
                data="{",
                content_type="application/json",
                **self.request_headers("alice-auth"),
            )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "Invalid request."})

        with (
            patch.object(
                WebAuthnManager,
                "verify_authentication_response",
                return_value=self.alice_old,
            ),
            patch.object(
                WebAuthnManager,
                "verify_registration_response",
                side_effect=BadSession(),
            ),
        ):
            response = self.client.post(
                "/credentials/add/",
                data=json.dumps({"credential": {"id": "expired"}}),
                content_type="application/json",
                **self.request_headers("alice-auth"),
            )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json(), {"error": "Registration session expired."})

    def test_login_get_returns_options_for_anonymous_user(self):
        with (
            patch.object(WebAuthnManager, "generate_authentication_options") as generate,
            patch(
                "server.junkit.junkit.auth.views.options_to_json",
                return_value='{"challenge":"login"}',
            ),
        ):
            generate.return_value = MagicMock()
            response = self.client.get("/login/", **self.request_headers())

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "authentication required"})
        self.assertEqual(response.headers.get("X-Webauthn-Options"), '{"challenge":"login"}')
        self.assertIn("no-cache", response.headers.get("Cache-Control", ""))
        generate.assert_called_once()
        self.assertEqual(generate.call_args.kwargs["ceremony_id"], "server.junkit.junkit.auth.views:login")

    def test_login_get_and_post_reject_already_authenticated_user(self):
        self.client.force_login(self.alice)

        get_response = self.client.get("/login/", **self.request_headers())
        self.assertEqual(get_response.status_code, 409)
        self.assertEqual(get_response.json(), {"error": "Already logged in."})

        post_response = self.client.post("/login/", **self.request_headers("alice-auth"))
        self.assertEqual(post_response.status_code, 409)
        self.assertEqual(post_response.json(), {"error": "Already logged in."})

    def test_login_post_rejects_missing_header_or_session(self):
        response_no_header = self.client.post("/login/", **self.request_headers())
        self.assertEqual(response_no_header.status_code, 400)
        self.assertEqual(response_no_header.json(), {"error": "Invalid request."})

        self.client.get("/login/", **self.request_headers())
        response_no_header_with_session = self.client.post("/login/", **self.request_headers())
        self.assertEqual(response_no_header_with_session.status_code, 400)
        self.assertEqual(response_no_header_with_session.json(), {"error": "Invalid request."})

    def test_login_post_rejects_failed_authentication(self):
        self.get_authentication_options("/login/")

        with patch.object(
            WebAuthnManager,
            "verify_authentication_response",
            side_effect=BadSession(),
        ):
            response = self.client.post("/login/", **self.request_headers("bad-auth"))

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {"error": "authentication failed"})
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_login_post_logs_in_user_on_valid_credential(self):
        self.get_authentication_options("/login/")

        with patch.object(
            WebAuthnManager,
            "verify_authentication_response",
            return_value=self.alice_old,
        ) as verify:
            response = self.client.post("/login/", **self.request_headers("alice-auth"))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"success": True})
        self.assertEqual(self.client.session.get("_auth_user_id"), str(self.alice.pk))
        verify.assert_called_once_with(
            credential="alice-auth",
            session_id=verify.call_args.kwargs["session_id"],
            ceremony_id="server.junkit.junkit.auth.views:login",
            user_id=None,
        )
