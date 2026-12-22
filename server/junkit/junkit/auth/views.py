"""
Built-in view sets.
This requires the user already has their own WebAuthnCredential.
"""

import json, logging

from django.contrib.auth import authenticate, login, update_session_auth_hash, get_user_model
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, JsonResponse
from django.utils.cache import add_never_cache_headers
from django.utils.decorators import method_decorator
from django.views import View
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json

from . import settings
from .core.managers import WebAuthnManager
from .decorators import require_authentication
from .helpers.exceptions import BadResponse, BadSession
from .models import WebAuthnCredential

from ..csrf.decorators import require_csrf
from ..pow.decorators import require_pow

User = get_user_model()

_BASE_CEREMONY_ID = __name__

logger = logging.getLogger(__name__)


# ------------------------------------------
# Views
# ------------------------------------------


class BaseView(View):
    @property
    def webauthn_manager(self) -> WebAuthnManager:
        return settings.WA_MANAGER

    @property
    def WebAuthnCredential(self) -> WebAuthnCredential:
        return self.webauthn_manager.credential_model


@method_decorator(require_csrf, name="dispatch")
@method_decorator(require_pow(1), name="dispatch")
class LoginView(BaseView):
    ceremony_id = f"{_BASE_CEREMONY_ID}:login"

    def get(self, request: HttpRequest) -> JsonResponse:
        if request.user.is_authenticated:
            return JsonResponse({"error": "Already logged in."}, status=409)

        if request.session.session_key is None:
            request.session.create()
            if request.session.session_key is None:
                request.session.save()

        wa_options = options_to_json(self.webauthn_manager.generate_authentication_options(
            session_id=request.session.session_key,
            ceremony_id=self.ceremony_id,
        ))

        response = JsonResponse({"error": "authentication required"}, status=403)
        response.headers[settings.WA_HTTP_HEADER_OPTIONS] = wa_options
        add_never_cache_headers(response)
        return response


    def post(self, request: HttpRequest) -> JsonResponse:
        if request.user.is_authenticated:
            return JsonResponse({"error": "Already logged in."}, status=409)

        wa_credential = request.headers.get(settings.WA_HTTP_HEADER_RESPONSE)
        if wa_credential is None or request.session.session_key is None:
            return JsonResponse({"error": "Invalid request."}, status=400)

        try:
            user = authenticate(
                request=request,
                wa_credential=wa_credential,
                wa_ceremony_id=self.ceremony_id,
            )
        except (BadSession, BadResponse):
            user = None

        if user is None:
            return JsonResponse({"error": "authentication failed"}, status=403)

        login(request, user)
        return JsonResponse({"success": True})
    

@method_decorator(require_csrf, name="dispatch")
@method_decorator(require_pow(1), name="dispatch")
class AddView(BaseView):
    # ------------------------------------------
    # Adaptor methods
    # ------------------------------------------

    def get_user_name(self, user: AbstractBaseUser) -> str:
        return user.get_username()

    def get_user_display_name(self, user: AbstractBaseUser) -> str:
        full_name = getattr(user, "get_full_name", None)
        return (full_name() if full_name else "") or self.get_user_name(user)

    # ------------------------------------------
    # View methods
    # ------------------------------------------
    
    @method_decorator(login_required)
    def get(self, request: HttpRequest) -> JsonResponse:
        username = self.get_user_name(request.user)
        display_name = self.get_user_display_name(request.user)

        options = self.webauthn_manager.generate_registration_options(
            user_name=username,
            user_display_name=display_name,
            session_id=request.session.session_key,
            ceremony_id=f"{_BASE_CEREMONY_ID}:add",
            user_id=request.user.pk,
        )
        return JsonResponse(json.loads(options_to_json(options)))

    @method_decorator(require_authentication(f"{_BASE_CEREMONY_ID}:add_consent"))
    def post(self, request: HttpRequest) -> JsonResponse:
        try:
            data = json.loads(request.body)
            if not isinstance(data, dict):
                return JsonResponse({"error": "Invalid request."}, status=400)

            credential = data.get("credential")
            if not isinstance(credential, (str, dict)):
                return JsonResponse({"error": "Invalid credential."}, status=400)

            old_hash = request.user.get_session_auth_hash()

            credential_db = self.webauthn_manager.verify_registration_response(
                credential=credential,
                session_id=request.session.session_key,
                ceremony_id=f"{_BASE_CEREMONY_ID}:add",
                activate_credential=True,
            )

            user = User._default_manager.get(pk=request.user.pk)
            if user.get_session_auth_hash() != old_hash:
                logger.debug("create_credential changed the session auth hash.")
                update_session_auth_hash(request, user)     # This makes sure the password changing logic doesn't invalidates the session that triggered it.

            return JsonResponse({
                "success": True,
                "credential": {
                    "aaguid": credential_db.aaguid,
                    "credential_id": bytes_to_base64url(bytes(credential_db.credential_id)),
                    "created_at": credential_db.created_at.isoformat(),
                }
            })

        except BadSession:
            return JsonResponse({"error": "Registration session expired."}, status=400)
        except BadResponse:
            return JsonResponse({"error": "Registration failed."}, status=400)
        except (json.JSONDecodeError, TypeError, ValueError):
            return JsonResponse({"error": "Invalid request."}, status=400)


@method_decorator(require_csrf, name="dispatch")
@method_decorator(require_pow(1), name="dispatch")
class DeleteView(BaseView):
    @method_decorator(require_authentication(f"{_BASE_CEREMONY_ID}:list"))
    def get(self, request: HttpRequest) -> JsonResponse:
        credentials = list(
            self.WebAuthnCredential.objects
            .filter(user=request.user)
            .order_by("created_at")
        )
        oldest = next((c.created_at for c in credentials if c.is_active), None)

        return JsonResponse({
            "credentials": [
                {
                    "aaguid": c.aaguid,
                    "credential_id": bytes_to_base64url(bytes(c.credential_id)),
                    "created_at": c.created_at.isoformat(),
                    "last_used_at": (
                        c.last_used_at.isoformat()
                        if c.last_used_at is not None
                        else None
                    ),
                    "deletable": oldest is not None and c.created_at > oldest,
                }
                for c in credentials
            ]
        })

    @method_decorator(require_authentication(f"{_BASE_CEREMONY_ID}:delete"))
    def post(self, request: HttpRequest) -> JsonResponse:
        # --- Validate input ---
        try:
            data = json.loads(request.body)
            credential_id = data["credential_id"]
            if not isinstance(credential_id, str) or not credential_id:
                raise ValueError
            credential_id = base64url_to_bytes(credential_id)

        except (KeyError, TypeError, ValueError):
            return JsonResponse({"error": "Invalid request."}, status=400)

        # --- DB logics ---
        credential_db = (
            self.WebAuthnCredential.objects
            .filter(user=request.user, credential_id=credential_id)
            .first()
        )
        if credential_db is None:
            return JsonResponse({"error": "Credential not found."}, status=404)

        if request.wa_credential.created_at >= credential_db.created_at:
            return JsonResponse({"error": "A credential registered earlier is required to remove this credential."}, status=409)

        credential_db.delete()

        return JsonResponse({
            "success": True,
            "credential_id": bytes_to_base64url(credential_id),
        })
