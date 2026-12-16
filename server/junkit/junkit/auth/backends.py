import logging

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.contrib.auth.base_user import AbstractBaseUser
from django.http import HttpRequest
from typing import Any
from webauthn.helpers.structs import AuthenticationCredential

from . import settings
from .core.managers import WebAuthnManager
from .helpers.exceptions import BadResponse, BadSession, BadUser
User = get_user_model()

logger = logging.getLogger(__name__)


class WebAuthnBackend(BaseBackend):
    """
    Methods:
        get_user:
        authenticate: This creates session.
    """
    @property
    def webauthn_manager(self) -> WebAuthnManager:
        return settings.WA_MANAGER

    def get_user(self, user_id: str):
        try:
            user = User._default_manager.get(pk=user_id)
        except User.DoesNotExist:
            return None

        return user if getattr(user, "is_active", True) else None

    def authenticate(
        self,
        request: HttpRequest,
        wa_credential: str | dict[str, object] | AuthenticationCredential,
        wa_ceremony_id: str,
        **kwargs: Any
    ) -> AbstractBaseUser | None:
        if (
            request is None
            or wa_credential is None
            or wa_ceremony_id is None
        ):
            return None

        if request.session.session_key is None:
            request.session.create()

        try:
            credential = self.webauthn_manager.verify_authentication_response(
                credential=wa_credential,
                session_id=request.session.session_key,
                ceremony_id=wa_ceremony_id,
                user_id=request.user.pk if request.user.is_authenticated else None
            )

        except (BadResponse, BadSession, BadUser) as e:
            logger.exception("WebAuthn authentication failed: %s", type(e).__name__)
            return None

        user = credential.user
        user.wa_credential = credential

        return user