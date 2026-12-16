from functools import wraps

from django.conf import settings
from django.http import HttpResponseForbidden
from django.views.decorators.csrf import (
    csrf_exempt,
    csrf_protect,
    ensure_csrf_cookie,
)

def require_csrf(view_func):
    """
    Run csrf_protect if header is present else 403 reject with csrf token set in cookie.
    """
    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if settings.CSRF_HEADER_NAME not in request.META:
            response = ensure_csrf_cookie(
                lambda req: HttpResponseForbidden("CSRF header required.")
            )(request)
            response.headers["X-Csrf-Required"] = "1"
            return response

        view_called = False

        def inner(req, *inner_args, **inner_kwargs):
            nonlocal view_called
            view_called = True
            return view_func(req, *inner_args, **inner_kwargs)

        response = csrf_protect(inner)(request, *args, **kwargs)
        if not view_called:
            response = ensure_csrf_cookie(lambda req: response)(request)
            response.headers["X-Csrf-Required"] = "1"
        return response

    return csrf_exempt(wrapper) # Needed to avoid middleware to prevent from setting csrf token in cookie.