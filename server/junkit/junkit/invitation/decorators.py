from functools import wraps

from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied

from .models import Invitation


def require_invitation(invitation_type: str):
    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapper(request, *args, **kwargs):
            filter_fields = {
                "invitee": request.user,
                "invitation_type": invitation_type,
            }

            if not Invitation.objects.filter(**filter_fields).exists():
                raise PermissionDenied()

            return view_func(request, *args, **kwargs)

        return wrapper

    return decorator