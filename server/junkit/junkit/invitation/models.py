from django.conf import settings as django_settings
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _

class Invitation(models.Model):
    inviter = models.ForeignKey(
        django_settings.AUTH_USER_MODEL, 
        on_delete=models.PROTECT,
        related_name="sent_invitations",
    )
    invitee = models.OneToOneField(
        django_settings.AUTH_USER_MODEL, 
        on_delete=models.PROTECT,
        related_name="received_invitation",
    )
    invitation_type = models.CharField(
        _("invitation type"),
        max_length=32,
        default="general",
    )
    created_at = models.DateTimeField(
        _("creation time"),
        auto_now_add=True
    )
    is_approved = models.BooleanField(default=False)


class InvitationQuota(models.Model):
    user = models.OneToOneField(
        django_settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="invitation_quota",
    )
    tokens = models.PositiveSmallIntegerField(default=2)
    refilled_at = models.DateTimeField(default=timezone.now)