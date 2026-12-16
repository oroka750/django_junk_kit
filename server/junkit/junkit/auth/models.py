from django.conf import settings as django_settings
from django.core.exceptions import ValidationError
from django.db import (
    IntegrityError,
    models,
    transaction,
)
from django.utils.translation import gettext_lazy as _
from webauthn.helpers.bytes_to_base64url import bytes_to_base64url
from webauthn.helpers.structs import AuthenticatorTransport, PublicKeyCredentialDescriptor, PublicKeyCredentialType

from . import settings

MAX_SLOT = settings.WA_MODEL_CREDENTIAL_MAX_SLOT


class WebAuthnCredential(models.Model):
    """
    A concrete class implementing a Credential model for webauthn.

    Fields follows
    "VerifiedRegistration" (return value of "verify_registraion_response()")
    from py-webauthn.webauthn.helpers.structs. Some fields are omitted as not required to store.
    """
    created_at = models.DateTimeField(
        _("creation time"),
        auto_now_add=True,
        help_text=_(""),
        editable=False
    )
    last_used_at = models.DateTimeField(
        _("last used time"),
        null=True,
        blank=True
    )
    is_active = models.BooleanField(
        _("active"),
        default=False,
        help_text=_("Designates whether this credential should be treated as active.")
    )
    slot = models.PositiveSmallIntegerField(
        _("slot"),
        editable=False,
        help_text=_("A number used to count how many credentials are registered to the user"),
    )
    user = models.ForeignKey(
        django_settings.AUTH_USER_MODEL,
        models.CASCADE,
        editable=False,
        verbose_name=_("user"),
        related_name="webauthn_credentials",
        help_text=_(""),
    )
    credential_id = models.BinaryField(
        _("credential id"),
        unique=True,
        editable=False,
        help_text=_("The generated credential's ID."),
    )
    credential_public_key = models.BinaryField(
        _("credential public key"),
        help_text=_("The generated credential's public key.")
    )
    sign_count = models.BigIntegerField(
        _("sign count"),
        default=0,
        help_text=_("How many times the authenticator says the credential was used."),
    )
    aaguid = models.CharField(
        _("aaguid"),
        max_length=48,
        help_text=_("A 128-bit identifier indicating the type and vendor of the authenticator."),
    )
    fmt = models.CharField(
        _("attestation format"),
        max_length=32,
        help_text=_("The attestation format."),
    )
    credential_type = models.CharField(
        _("credential type"),
        max_length=16,
        help_text=_("The literal string 'public-key'. https://www.w3.org/TR/webauthn-2/#enumdef-publickeycredentialtype")
    )
    user_verified = models.BooleanField(
        _("user verified"),
        help_text=_("Indicates whether the user was verified by the authenticator.")
    )
    attestation_object = models.BinaryField(
        _("attestation object"),
        help_text=_("The raw attestation object for later scrutiny.")
    )
    credential_device_type = models.CharField(
        _("credential device type"),
        max_length=32,
        help_text=_("A determination of the number of devices a credential can be used from.")
    )
    credential_backed_up = models.BooleanField(
        _("crededntial backed up"),
        help_text=_("")
    )
    authenticator_transports = models.JSONField(
        _("Authenticator transport"),
        default=list,
        blank=True,
        help_text=_("Designates how clients might communicate with a particular authenticator. https://www.w3.org/TR/webauthn-2/#enum-transport")
    )

    @property
    def credential_descriptor(self) -> PublicKeyCredentialDescriptor:
        return PublicKeyCredentialDescriptor(
            id=self.credential_id,
            type=PublicKeyCredentialType(self.credential_type),
            transports=[AuthenticatorTransport(transport) for transport in self.authenticator_transports]
        )

    def __str__(self):
        return f"{self.user.username} - {bytes_to_base64url(self.credential_id)}"

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["user", "slot"], name="webauthn_unique_slot_per_user"),
            models.CheckConstraint(condition=models.Q(slot__gte=1, slot__lte=MAX_SLOT), name="webauthn_slot_in_range"),
        ]

    def save(self, *args, **kwargs):
        # Bind free slot or fail when creating
        with transaction.atomic():
            User = self._meta.get_field("user").remote_field.model
            User.objects.select_for_update().get(pk=self.user_id)
            if self._state.adding and self.slot is None:
                used_slot = set(type(self).objects.filter(user_id=self.user_id).values_list("slot", flat=True))
                free_slot = next((slot for slot in range(1, MAX_SLOT + 1) if slot not in used_slot), None)
                if free_slot is None:
                    raise ValidationError(_("Credential limit reached."))
                self.slot = free_slot

            try:
                super().save(*args, **kwargs)
            except IntegrityError:
                raise ValidationError(_("Could not register the credential. Please retry."))