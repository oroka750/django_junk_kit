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
    protect = csrf_protect(view_func)
    reject = ensure_csrf_cookie(lambda request: HttpResponseForbidden("CSRF header required."))

    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if settings.CSRF_HEADER_NAME in request.META:
            return protect(request, *args, **kwargs)
        return reject(request)

    return csrf_exempt(wrapper) # Needed to avoid middleware to prevent from setting csrf token in cookie.