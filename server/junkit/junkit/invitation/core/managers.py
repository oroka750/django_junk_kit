from __future__ import annotations

import logging, secrets

from dataclasses import dataclass, field, fields
from datetime import timedelta
from django.core.exceptions import ValidationError
from django.db import DatabaseError, transaction
from django.urls import reverse
from django.utils import timezone
from urllib.parse import urlencode, urlsplit
from typing import Any, TYPE_CHECKING

from ..helpers.exceptions import BadResponse, BadSession, InvalidArgument
from .stores import AbstractBaseInvitationStore, InvitationStoreLocMem

if TYPE_CHECKING:
    from ..models import Invitation, InvitationQuota

logger = logging.getLogger(__name__)


@dataclass
class InvitationManager:
    origin: str
    expiry: int
    quota_refill: timedelta
    quota_max: int
    invitation_store: AbstractBaseInvitationStore
    quota_model: type[InvitationQuota] | None = field(default=None, init=False, repr=False)
    invitation_model: type[Invitation] | None = field(default=None, init=False, repr=False)

    _finalized: bool = field(default=False, init=False, repr=False)

    def __setattr__(self, name: str, value: Any) -> None:
        if self._finalized:
            raise AttributeError("InvitationManager is immutable.")
        object.__setattr__(self, name, value)

    def __init__(
        self,
        origin: str,
        expiry: int = 86400,
        quota_refill = timedelta(days=1),
        quota_max: int = 3,
        invitation_store: AbstractBaseInvitationStore | None = None,
    ) -> None:
        if not origin or not isinstance(origin, str):
            raise InvalidArgument("origin must be a non-empty string.")
        try:
            parsed = urlsplit(origin)
            _ = parsed.port

            if not (
                parsed.scheme in ("https", "http")
                and parsed.hostname
                and parsed.username is None
                and parsed.password is None
                and not parsed.path
                and not parsed.query
                and not parsed.fragment
            ):
                raise ValueError()
        except ValueError as e:
            raise InvalidArgument("origin is malformed.") from e
        
        if type(expiry) is not int or expiry <= 0:
            raise InvalidArgument("expiry must be a positive integer.")

        if not isinstance(quota_refill, timedelta) or quota_refill <= timedelta(0):
            raise InvalidArgument("quota_refill must be a positive timedelta.")
        
        if type(quota_max) is not int or quota_max <= 0:
            raise InvalidArgument("quota_max must be a positive integer.")

        if invitation_store is not None:
            if not isinstance(invitation_store, AbstractBaseInvitationStore):
                raise InvalidArgument("invitation_store must be an instance of AbstractBaseInvitationStore.")
        else:
            invitation_store = InvitationStoreLocMem()

        if isinstance(invitation_store, InvitationStoreLocMem):
            logger.warning("InvitationManager.__init__(): InvitationStoreLocMem is highly DISCOURAGED to use in production.")

        # Populate
        loc_vars = locals()
        for f in fields(self):
            if f.name in loc_vars:
                object.__setattr__(self, f.name, loc_vars[f.name])
            elif f.name == "invitation_model":
                object.__setattr__(self, f.name, None)
            elif f.name == "quota_model":
                object.__setattr__(self, f.name, None)
            elif f.name == "_finalized":
                object.__setattr__(self, f.name, False)

    # ------------------------------------------
    # Private methods
    # ------------------------------------------

    def _finalize(self) -> None:
        if self._finalized:
            raise RuntimeError("InvitationManager is already finalized.")

        from ..models import Invitation, InvitationQuota

        object.__setattr__(self, "invitation_model", Invitation)
        object.__setattr__(self, "quota_model", InvitationQuota)
        object.__setattr__(self, "_finalized", True)

    def _ensure_finalized(self) -> None:
        if not self._finalized or self.invitation_model is None:
            raise RuntimeError("InvitationManager is not finalized.")

    def _generate_inv_key(self, invitation_type: str) -> str:
        return f"inv:{invitation_type}:{secrets.token_urlsafe(32)}"

    def _consume_invitation_token(self, inviter_id) -> int:
        self.quota_model.objects.get_or_create(user__id=inviter_id)

        with transaction.atomic():
            quota = self.quota_model.objects.select_for_update().get(user__id=inviter_id)

            now = timezone.now()
            gained = (now - quota.refilled_at) // self.quota_refill

            if quota.tokens + gained >= self.quota_max:
                quota.tokens = self.quota_max
                quota.refilled_at = now
            else:
                quota.tokens += gained
                quota.refilled_at += gained * self.quota_refill

            if quota.tokens <= 0:
                raise BadSession()
            
            quota.tokens -= 1
            quota.save(update_fields=["tokens", "refilled_at"])

        return quota.tokens

    # ------------------------------------------
    # Public methods
    # ------------------------------------------

    def generate_invitation(
        self, 
        inviter_id: str, 
        invitation_type: str = "general"
    ) -> str:
        self._ensure_finalized()

        if not isinstance(inviter_id, str) or not inviter_id:
            raise InvalidArgument("inviter_id must be a non-empty str.")
        if not isinstance(invitation_type, str) or not invitation_type:
            raise InvalidArgument("invitation_type must be a non-empty str.")

        self._consume_invitation_token(inviter_id)
        key = self._generate_inv_key(invitation_type)
        self.invitation_store.store_inv(key, inviter_id, self.expiry)
        return key
    

    def generate_invitation_url(
        self, 
        inviter_id: str, 
        invitation_type: str = "general"
    ) -> str:
        key = self.generate_invitation(inviter_id, invitation_type)
        return f"{self.origin}{reverse('accept_invitation')}?{urlencode({'inv': key})}"


    def verify_invitation(self, inv: str, invitee_id: str) -> Invitation:
        self._ensure_finalized()

        if not isinstance(inv, str) or not inv:
            raise InvalidArgument("inv must be a non-empty str.")
        if not isinstance(invitee_id, str) or not invitee_id:
            raise InvalidArgument("invitee_id must be a non-empty str.")

        inviter_id = self.invitation_store.pop_inv(inv)
        if inviter_id is None or inviter_id == invitee_id:
            raise BadSession()

        _, invitation_type, _ = inv.split(":")

        invitation = self.invitation_model(
            inviter_id=inviter_id,
            invitee_id=invitee_id,
            invitation_type=invitation_type,
        )

        try:
            with transaction.atomic():
                invitation.save(force_insert=True)
        except (DatabaseError, ValidationError) as e:
            raise BadResponse("Could not save invitation.") from e

        return invitation