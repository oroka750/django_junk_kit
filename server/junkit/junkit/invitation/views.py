from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, HttpResponseBadRequest
from django.views.decorators.http import require_GET

from . import settings
from .helpers.exceptions import BadResponse, BadSession
from .core.managers import InvitationManager


@login_required
@require_GET
def accept_invitation(request):
    invitation_manager: InvitationManager = settings.INV_MANAGER

    inv = request.GET.get("inv", "")
    if inv is None:
        return HttpResponseBadRequest("Invalid invitation.")

    try:
        invitation_manager.verify_invitation(inv, str(request.user.pk))
    except (BadSession, BadResponse):
        return HttpResponseBadRequest("Invalid invitation.")

    return HttpResponse("OK")