import logging

from django.conf import settings as django_settings
from django.contrib.auth import authenticate, login
from django.http import JsonResponse, HttpRequest
from django.utils.cache import add_never_cache_headers
from functools import wraps
from webauthn.helpers import options_to_json

from . import settings
from .core.managers import WebAuthnManager
from .helpers.exceptions import InvalidArgument

logger = logging.getLogger(__name__)

def require_authentication(
    ceremony_id: str,
    cycle_key: bool = True
):
    """
    Args:
        ceremony_id:

    Returns:
        403: Indicates that the request has no valid wa response.
    """
    if not isinstance(ceremony_id, str):
        raise InvalidArgument('ceremony_id must be a str')
    if type(cycle_key) is not bool:
        raise InvalidArgument('cycle_key must be a bool')

    def decorator(view_func):
        @wraps(view_func)
        def _wrapped_view(
            request: HttpRequest,
            *args,
            **kwargs
        ):
            wa_manager: WebAuthnManager = settings.WA_MANAGER
            http_header_wa_options: str = settings.WA_HTTP_HEADER_OPTIONS
            http_header_wa_response: str = settings.WA_HTTP_HEADER_RESPONSE

            request.user.is_authenticated   # This makes sure the session middleware loads session. Do not remove.
            if request.session.session_key is None:
                request.session.create()

            # Handle wa response
            wa_credential = request.headers.get(http_header_wa_response)
            if wa_credential is not None:
                user = authenticate(
                    request=request,
                    wa_credential=wa_credential,
                    wa_ceremony_id=ceremony_id,
                )

                if user is None:
                    response = JsonResponse({"error": "authentication failed"}, status=403)
                    add_never_cache_headers(response)
                    return response

                if not request.user.is_authenticated:
                    login(request, user)
                elif cycle_key:
                    request.session.cycle_key()

                request.wa_credential = user.wa_credential

                return view_func(request, *args, **kwargs)

            # Handle wa options
            wa_options = options_to_json(wa_manager.generate_authentication_options(
                session_id=request.session.session_key,
                ceremony_id=ceremony_id,
                user_id=request.user.pk
            ))

            response = JsonResponse({"error": "authentication required"}, status=403)
            response.headers[http_header_wa_options] = wa_options
            add_never_cache_headers(response)

            return response
        return _wrapped_view
    return decorator