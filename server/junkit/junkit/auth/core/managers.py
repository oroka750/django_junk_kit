"""Core WebAuthn ceremony manager (Different from django's orm manager).

Orchestrates registration and authentication ceremonies according to the W3C WebAuthn
specification, handling cryptographic challenge lifecycles, options generation,
response verification, and Django credential persistence.
"""

from __future__ import annotations

import base64, copy, hashlib, hmac, logging

from collections.abc import Mapping, Sequence
from cryptography.fernet import Fernet
from dataclasses import dataclass, field, fields
from django.core.exceptions import ValidationError
from django.db import DatabaseError, transaction
from django.utils import timezone
from hashlib import sha256
from types import MappingProxyType
from typing import Any, Self, TYPE_CHECKING
from urllib.parse import urlsplit
from webauthn.authentication.generate_authentication_options import generate_authentication_options
from webauthn.authentication.verify_authentication_response import verify_authentication_response, VerifiedAuthentication
from webauthn.helpers import (
    parse_authentication_credential_json,
    parse_registration_credential_json,
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.exceptions import (
    InvalidAuthenticationResponse,
    InvalidJSONStructure,
    InvalidRegistrationResponse,
)
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AttestationFormat,
    AuthenticationCredential,
    AuthenticatorTransport,
    AuthenticatorSelectionCriteria,
    CredentialDeviceType,
    PublicKeyCredentialCreationOptions,
    PublicKeyCredentialHint,
    PublicKeyCredentialRequestOptions,
    PublicKeyCredentialType,
    RegistrationCredential,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from webauthn.registration.generate_registration_options import generate_registration_options
from webauthn.registration.verify_registration_response import verify_registration_response, VerifiedRegistration

from ..helpers.exceptions import (
    BadResponse,
    BadSession,
    BadUser,
    InvalidArgument,
    StoreError
)
from ..helpers.structs import WebAuthnChallenge, WebAuthnCeremonyType
from .stores import AbstractBaseWebAuthnChallengeStore, WebAuthnChallengeStoreLocMem

if TYPE_CHECKING:
    from ..models import WebAuthnCredential

logger = logging.getLogger(__name__)

@dataclass
class WebAuthnManager:
    """Manages WebAuthn registration and authentication ceremonies.

    Encapsulates Relying Party (RP) configuration, options(challenge) generation + cache + verification,
    and db delegation.

    Note: Credential model is bound to User model (request.user). And that user model must be a subclass of AbstractBaseUser model.

    Except for rp_id, origin and rp_name, the ceremony settings below are defaults:
    the public methods accept keyword arguments which take precedence when not None.
    Overrides are not remembered between generate_*() and verify_*(), so pass the same
    policy to both.

    Attributes:
        rp_id: The Relying Party identifier (e.g. 'example.com' or 'localhost').
        origin: The expected origin(s) (e.g. 'https://example.com:443').
        rp_name: The display name of the Relying Party.
        timeout: Timeout in milliseconds for ceremonies on the client. Defaults to 60000.
        attestation: Attestation conveyance preference. Defaults to NONE.
        authenticator_selection: Selection criteria (platform).
        supported_pub_key_algs: List of accepted COSE algorithm identifiers.
        hints: Optional hints for the client's credential creation dialog.
        require_user_presence: Whether user presence (UP) is mandatory. Defaults to True.
        pem_root_certs_bytes_by_fmt: Root certs for verifying attestation statements.
        verify_sign_count: Whether to verify that signature counter increments on auth.
    """
    rp_id: str
    origin: Sequence[str]
    rp_name: str
    timeout: int
    attestation: AttestationConveyancePreference
    authenticator_selection: AuthenticatorSelectionCriteria | None
    supported_pub_key_algs: Sequence[COSEAlgorithmIdentifier]
    hints: Sequence[PublicKeyCredentialHint] | None
    require_user_presence: bool
    pem_root_certs_bytes_by_fmt: Mapping[AttestationFormat, Sequence[bytes]] | None     # ?
    verify_sign_count: bool
    challenge_store: AbstractBaseWebAuthnChallengeStore
    challenge_fernet: Fernet | None = field(default=None, init=False, repr=False)
    credential_model: type[WebAuthnCredential] | None = field(default=None, init=False, repr=False)
    key: bytes | None = field(default=None, init=False, repr=False)

    _finalized: bool = field(default=False, init=False, repr=False)

    @property
    def user_verification(self) -> UserVerificationRequirement:
        return self.authenticator_selection.user_verification

    @property
    def _origin(self) -> str | list[str]:
        return list(self.origin) if len(self.origin) > 1 else self.origin[0]

    @property
    def require_user_verification(self) -> bool:
        return self.user_verification is UserVerificationRequirement.REQUIRED

    def __getattr__(self, name: str) -> Self:
        try:
            return self.__dict__["_permissions"][name]
        except KeyError:
            raise AttributeError(name) from None

    def __setattr__(self, name: str, value: Any) -> None:
        if self._finalized:
            raise AttributeError("WebAuthnManager is immutable.")
        object.__setattr__(self, name, value)

    def __init__(
        self,
        rp_id: str,
        origin: Sequence[str] | str,
        rp_name: str,
        timeout: int = 60000,
        attestation: AttestationConveyancePreference = AttestationConveyancePreference.NONE,
        authenticator_selection: AuthenticatorSelectionCriteria | None = None,
        supported_pub_key_algs: Sequence[COSEAlgorithmIdentifier] = (
            COSEAlgorithmIdentifier.ML_DSA_65,
            COSEAlgorithmIdentifier.ECDSA_SHA_256,
            COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
        ),
        hints: Sequence[PublicKeyCredentialHint] | None = None,
        require_user_presence: bool = True,
        pem_root_certs_bytes_by_fmt: Mapping[AttestationFormat, Sequence[bytes]] | None = None,
        verify_sign_count: bool = False,
        challenge_store: AbstractBaseWebAuthnChallengeStore | None = None,
    ) -> None:
        try:
            origin = (origin,) if isinstance(origin, str) else tuple(origin)
        except TypeError as e:
            raise InvalidArgument("invalid configuration value") from e

        if not rp_id or not isinstance(rp_id, str):
            raise InvalidArgument("rp_id must be a non-empty string.")
        if not rp_name or not isinstance(rp_name, str):
            raise InvalidArgument("rp_name must be a non-empty string.")

        if not origin or not all(isinstance(o, str) and o for o in origin):
            raise InvalidArgument("origin must contain non-empty strings.")
        try:
            for o in origin:
                parsed = urlsplit(o)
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
        if len(origin) != len(set(origin)):
            raise InvalidArgument("origin must not contain duplicates.")

        timeout = self._normalize_timeout(timeout)
        attestation = self._normalize_attestation(attestation)
        require_user_presence = self._normalize_bool("require_user_presence", require_user_presence)
        verify_sign_count = self._normalize_bool("verify_sign_count", verify_sign_count)
        authenticator_selection = self._normalize_authenticator_selection(
            authenticator_selection if authenticator_selection is not None
            else AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            )
        )
        supported_pub_key_algs = self._normalize_supported_pub_key_algs(supported_pub_key_algs)
        if hints is not None:
            hints = self._normalize_hints(hints)
        if pem_root_certs_bytes_by_fmt is not None:
            pem_root_certs_bytes_by_fmt = self._normalize_pem_root_certs(pem_root_certs_bytes_by_fmt)

        if challenge_store is not None:
            if not isinstance(challenge_store, AbstractBaseWebAuthnChallengeStore):
                raise InvalidArgument("challenge_store must be an instance of AbstractBaseWebAuthnChallengeStore.")
        else:
            challenge_store = WebAuthnChallengeStoreLocMem()

        if isinstance(challenge_store, WebAuthnChallengeStoreLocMem):
            logger.warning("WebAuthnManager.__init__(): WebAuthnChallengeStoreLocMem is highly DISCOURAGED to use in production.")

        # Populate
        loc_vars = locals()
        for f in fields(self):
            if f.name in loc_vars:
                object.__setattr__(self, f.name, loc_vars[f.name])
            elif f.name == "challenge_fernet":
                object.__setattr__(self, f.name, None)
            elif f.name == "credential_model":
                object.__setattr__(self, f.name, None)
            elif f.name == "key":
                object.__setattr__(self, f.name, None)
            elif f.name == "_finalized":
                object.__setattr__(self, f.name, False)

    # ------------------------------------------
    # Private methods
    # ------------------------------------------

    @staticmethod
    def _normalize_timeout(timeout: int) -> int:
        if type(timeout) is not int or not (30000 <= timeout <= 600000):
            raise InvalidArgument("timeout must be an integer between 30000 and 600000 ms.")
        return timeout

    @staticmethod
    def _normalize_attestation(attestation: AttestationConveyancePreference) -> AttestationConveyancePreference:
        if not isinstance(attestation, AttestationConveyancePreference):
            raise InvalidArgument("attestation must be AttestationConveyancePreference.")
        return attestation

    @staticmethod
    def _normalize_bool(name: str, value: bool) -> bool:
        if type(value) is not bool:
            raise InvalidArgument(f"{name} must be bool.")
        return value

    @staticmethod
    def _normalize_user_verification(user_verification: UserVerificationRequirement) -> UserVerificationRequirement:
        if not isinstance(user_verification, UserVerificationRequirement):
            raise InvalidArgument("user_verification must be UserVerificationRequirement.")
        return user_verification

    @staticmethod
    def _normalize_authenticator_selection(
        authenticator_selection: AuthenticatorSelectionCriteria,
    ) -> AuthenticatorSelectionCriteria:
        if not isinstance(authenticator_selection, AuthenticatorSelectionCriteria):
            raise InvalidArgument("authenticator_selection must be AuthenticatorSelectionCriteria.")
        authenticator_selection = copy.copy(authenticator_selection)
        if authenticator_selection.resident_key is None:
            authenticator_selection.resident_key = ResidentKeyRequirement.PREFERRED
        if authenticator_selection.user_verification is None:
            authenticator_selection.user_verification = UserVerificationRequirement.REQUIRED
        return authenticator_selection

    @staticmethod
    def _normalize_supported_pub_key_algs(
        algs: Sequence[COSEAlgorithmIdentifier],
    ) -> tuple[COSEAlgorithmIdentifier, ...]:
        try:
            algs = tuple(algs)
        except TypeError as e:
            raise InvalidArgument("supported_pub_key_algs must be a sequence.") from e
        if not algs:
            raise InvalidArgument("supported_pub_key_algs must not be empty.")
        if not all(isinstance(alg, COSEAlgorithmIdentifier) for alg in algs):
            raise InvalidArgument("supported_pub_key_algs must contain only COSEAlgorithmIdentifier values.")
        return algs

    @staticmethod
    def _normalize_hints(hints: Sequence[PublicKeyCredentialHint]) -> tuple[PublicKeyCredentialHint, ...]:
        try:
            hints = tuple(hints)
        except TypeError as e:
            raise InvalidArgument("hints must be a sequence.") from e
        if not all(isinstance(h, PublicKeyCredentialHint) for h in hints):
            raise InvalidArgument("hints must contain only PublicKeyCredentialHint values.")
        return hints

    @staticmethod
    def _normalize_pem_root_certs(
        certs_by_fmt: Mapping[AttestationFormat, Sequence[bytes]],
    ) -> Mapping[AttestationFormat, tuple[bytes, ...]]:
        try:
            cleaned = {fmt: tuple(certs) for fmt, certs in certs_by_fmt.items()}
        except (AttributeError, TypeError) as e:
            raise InvalidArgument("invalid pem_root_certs_bytes_by_fmt.") from e
        for fmt, certs in cleaned.items():
            if not isinstance(fmt, AttestationFormat) or not all(isinstance(c, bytes) for c in certs):
                raise InvalidArgument("Invalid format keys or non-bytes certificates in pem_root_certs_bytes_by_fmt.")
        return MappingProxyType(cleaned)


    def _finalize(self) -> None:
        if self._finalized:
            raise RuntimeError("WebAuthnManager is already finalized.")

        from django.conf import settings
        from ..models import WebAuthnCredential

        salt = f"{type(self).__module__}.{type(self).__qualname__}".encode()
        key = hmac.digest(settings.SECRET_KEY.encode(), salt, hashlib.sha256)
        challenge_key = base64.urlsafe_b64encode(hmac.digest(key, b"webkit.webauthn.challenge-store.v1", hashlib.sha256))

        self.init_models()
        object.__setattr__(self, "key", key)
        object.__setattr__(self, "challenge_fernet", Fernet(challenge_key))
        object.__setattr__(self, "credential_model", WebAuthnCredential)
        object.__setattr__(self, "_finalized", True)

    def _ensure_finalized(self) -> None:
        if (
            not self._finalized
            or self.credential_model is None
            or self.challenge_fernet is None
            or self.key is None
        ):
            raise RuntimeError("WebAuthnManager is not finalized.")

    def _generate_challenge_key(
        self,
        session_id: str,
        ceremony_id: str,
    ) -> str:
        """Generates a namespaced, collision-resistant Redis key for a ceremony challenge.

        Combines ceremony_id and session_id with length prefix encoding to prevent
        concatenation collision attacks, prefixed with CHALLENGE_KEY_PREFIX.
        """
        parts = (ceremony_id, session_id)
        data = b"".join(len(b).to_bytes(4, "big") + b for b in (p.encode("utf-8") for p in parts))
        return f"wa_challenge:{sha256(data).hexdigest()}"

    def _normalize_user_id(
        self,
        user_id: str | int | None,
    ) -> str | None:
        user_id = str(user_id) if type(user_id) is int else user_id
        if user_id is not None and (not isinstance(user_id, str) or not user_id):
            raise InvalidArgument("user_id must be a non-empty str.")

        return user_id

    def _normalize_other_info(
        self,
        other_info: str | int | None,
    ) -> str | None:
        other_info = str(other_info) if type(other_info) is int else other_info
        if other_info is not None and (not isinstance(other_info, str) or not other_info):
            raise InvalidArgument("other_info must be a non-empty str or None.")

        return other_info

    # ------------------------------------------
    # Adaptor methods
    # ------------------------------------------

    def init_models(self) -> None:
        """
        An adaptor method called in _finalize(). Intended to allow importing django models
        and populating them to class attributes bypassing AppRegistryNotReady error.
        """
        pass

    def update_credential(
        self,
        cached_data: WebAuthnChallenge,
        credential: AuthenticationCredential,
        credential_verified: VerifiedAuthentication,
        credential_db: WebAuthnCredential,
        *,
        verify_sign_count: bool | None = None,
    ) -> WebAuthnCredential:
        """
        super().update_credential(cached_data, credential, credential_verified, credential_db,
        verify_sign_count=verify_sign_count) must be called when overriding.
        Override this one if the cached_data.user_id is actually a unique user identifier other than user.pk for example.

        This method is called within a transaction.atomic().
        Using transaction.atomic within this method is not required (or results in nested transaction).
        """
        if verify_sign_count is None:
            verify_sign_count = self.verify_sign_count
        now = timezone.now()

        # --- Build filter ---
        filter_fields = {
            "pk": credential_db.pk,
            "user__is_active": True,
            "is_active": True
        }

        update_fields = {"last_used_at": now}
        if verify_sign_count:
            filter_fields["sign_count"] = credential_db.sign_count
            update_fields["sign_count"] = credential_verified.new_sign_count

        # --- Apply update to db ---
        try:
            updated = (
                self.credential_model.objects
                .filter(**filter_fields)
                .update(**update_fields)
            )
            if updated != 1:
                raise BadResponse("Credential was modified, deactivated or deleted during ceremony.")

        except (DatabaseError, ValidationError) as e:
            raise BadResponse("Credential counter update failed.") from e

        # --- Reflect update to local var ---
        credential_db.last_used_at = now
        if verify_sign_count:
            credential_db.sign_count = credential_verified.new_sign_count

        return credential_db

    def create_credential(
        self,
        cached_data: WebAuthnChallenge,
        credential: RegistrationCredential,
        credential_verified: VerifiedRegistration,
        activate_credential: bool,
    ) -> WebAuthnCredential:
        """
        super().create_credential(cached_data, credential, credential_verified, activate_credential) must be called when overriding.

        Override this one if the cached_data.user_id cannot be preserved due to db constraint: if making a user model right before creating
        credential model and using the brand new user model's pk is desirable.

        Make sure the cached_data.user_id is present when calling super().create_credential().

        This method is called within a transaction.atomic().
        Using transaction.atomic within this method is not required (or results in nested transaction).
        """
        if cached_data.user_id is None:
            raise InvalidArgument("cached_data.user_id must be a str.")

        raw_transports = credential.response.transports or []
        transports = [ transport.value if isinstance(transport, AuthenticatorTransport) else AuthenticatorTransport(transport).value for transport in raw_transports]

        credential_db = self.credential_model(
            user_id=cached_data.user_id,
            credential_id=bytes(credential_verified.credential_id),
            credential_public_key=bytes(credential_verified.credential_public_key),
            sign_count=credential_verified.sign_count,
            aaguid=credential_verified.aaguid,
            fmt=AttestationFormat(credential_verified.fmt).value,
            credential_type=PublicKeyCredentialType(credential_verified.credential_type).value,
            user_verified=credential_verified.user_verified,
            attestation_object=bytes(credential_verified.attestation_object),
            credential_device_type=CredentialDeviceType(credential_verified.credential_device_type).value,
            credential_backed_up=credential_verified.credential_backed_up,
            authenticator_transports=transports,
            is_active=activate_credential,
        )

        try:
            credential_db.save(force_insert=True)
        except (DatabaseError, ValidationError) as e:
            raise BadResponse("Could not save credential.") from e

        return credential_db

    # ------------------------------------------
    # Public methods
    # ------------------------------------------

    def generate_authentication_options(
        self,
        session_id: str,
        ceremony_id: str,
        user_id: str | int | None = None,
        other_info: str | int | None = None,
        *,
        timeout: int | None = None,
        user_verification: UserVerificationRequirement | None = None,
    ) -> PublicKeyCredentialRequestOptions:
        """Generates PublicKeyCredentialRequestOptions for navigator.credentials.get().

        If user_id is provided, authentication is restricted to that user's active
        credentials (populating allowCredentials). If user_id is omitted and

        Args:
            session_id: Browser session identifier.
            ceremony_id: Identifier for the ceremony to prevent cross-ceremony replay.
            user_id: must be User model's pk (request.user.id: MUST NOT be a user supplied value) or None.
            timeout: Overrides self.timeout (also used as the challenge expiry).
            user_verification: Overrides self.user_verification.
                Pass the same value to verify_authentication_response().

        Returns:
            PublicKeyCredentialRequestOptions to send to the browser.

        Raises:
            InvalidArgument: If arguments fail validation.
            BadUser: If user_id was provided but does not match any User in db.
            BadSession: If storing the challenge fails.
        """
        self._ensure_finalized()

        if not isinstance(session_id, str) or not session_id:
            raise InvalidArgument("session_id must be a non-empty str.")
        if not isinstance(ceremony_id, str) or not ceremony_id:
            raise InvalidArgument("ceremony_id must be a non-empty str.")

        user_id = self._normalize_user_id(user_id)
        other_info = self._normalize_other_info(other_info)

        timeout = self.timeout if timeout is None else self._normalize_timeout(timeout)
        user_verification = self.user_verification if user_verification is None else self._normalize_user_verification(user_verification)

        allow_credentials = None
        if user_id is not None:
            try:
                credentials = self.credential_model.objects.filter(
                    user_id=user_id,
                    user__is_active=True,
                    is_active=True,
                ).only(
                    "credential_id",
                    "credential_type",
                    "authenticator_transports",
                )
                allow_credentials = [credential.credential_descriptor for credential in credentials]
            except (ValueError, ValidationError) as e:
                raise InvalidArgument() from e

            if not allow_credentials:
                raise BadUser()

        options = generate_authentication_options(
            rp_id=self.rp_id,
            timeout=timeout,
            allow_credentials=allow_credentials,
            user_verification=user_verification,
        )

        try:
            self.challenge_store.store_challenge(
                fernet=self.challenge_fernet,
                challenge_key=self._generate_challenge_key(session_id, ceremony_id),
                challenge=WebAuthnChallenge(
                    challenge=options.challenge,
                    ceremony_type=WebAuthnCeremonyType.AUTHENTICATION,
                    user_id=user_id,
                    other_info=other_info
                ),
                expiry=timeout
            )
        except StoreError as e:
            raise BadSession() from e

        return options

    def verify_authentication_response(
        self,
        credential: str | dict[str, object] | AuthenticationCredential,
        session_id: str,
        ceremony_id: str,
        user_id: str | int | None = None,
        *,
        user_verification: UserVerificationRequirement | None = None,
        verify_sign_count: bool | None = None,
    ) -> WebAuthnCredential:
        """Verifies the assertion credential from navigator.credentials.get().

        Validates the challenge atomically (preventing replay attacks), ensures user
        binding, verifies cryptographic signature and User Verification (UV) flags,
        and conditionally updates the signature counter if verify_sign_count is True.

        Args:
            credential: Response from navigator.credentials.get() (JSON str, dict, or AuthenticationCredential).
            session_id: Session identifier string.
            ceremony_id: Ceremony identifier string.
            user_id: Optional user identifier expected to authenticate.
            user_verification: Overrides self.user_verification. UV is enforced only if REQUIRED.
            verify_sign_count: Overrides self.verify_sign_count.

        Returns:
            WebAuthnCredential

        Raises:
            InvalidArgument: If inputs fail type/value validation.
            BadSession: If session challenge is missing, expired, or user mismatch.
            BadResponse: If signature verification or credential lookup fails.
        """
        self._ensure_finalized()

        if isinstance(credential, (str, dict)):
            try:
                credential = parse_authentication_credential_json(credential)
            except (InvalidAuthenticationResponse, InvalidJSONStructure):
                raise BadResponse()
        if not isinstance(credential, AuthenticationCredential):
            raise BadResponse()
        if not isinstance(session_id, str) or not session_id:
            raise InvalidArgument("session_id must be a non-empty str.")
        if not isinstance(ceremony_id, str) or not ceremony_id:
            raise InvalidArgument("ceremony_id must be a non-empty str.")

        user_id = self._normalize_user_id(user_id)

        # Validate overrides before the challenge is consumed.
        user_verification = self.user_verification if user_verification is None else self._normalize_user_verification(user_verification)
        verify_sign_count = self.verify_sign_count if verify_sign_count is None else self._normalize_bool("verify_sign_count", verify_sign_count)

        # --- Stateful validation + cryptographic signature verification (CPU-intensive, no DB lock held) ---
        try:
            cached_data = self.challenge_store.pop_challenge(
                fernet=self.challenge_fernet,
                challenge_key=self._generate_challenge_key(session_id, ceremony_id)
            )

            if cached_data is None:
                raise BadSession()

            if cached_data.user_id != user_id:
                raise BadSession()

            if cached_data.ceremony_type != WebAuthnCeremonyType.AUTHENTICATION:
                raise BadSession()

        except StoreError as e:
            raise BadSession() from e

        filter_fields = {
            "credential_id": credential.raw_id,
            "user__is_active": True,
            "is_active": True
        }
        if cached_data.user_id is not None:
            filter_fields["user_id"] = cached_data.user_id

        try:
            credential_db = (
                self.credential_model.objects
                .select_related("user")
                .filter(**filter_fields)
                .first()
            )
        except (DatabaseError, ValueError, ValidationError) as e:
            raise BadResponse("Credential lookup failed.") from e

        if credential_db is None:
            raise BadResponse("Credential not registered or inactive.")

        if cached_data.user_id is not None and str(credential_db.user_id) != cached_data.user_id:
            raise BadSession()

        try:
            credential_verified = verify_authentication_response(
                credential=credential,
                expected_challenge=cached_data.challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self._origin,
                credential_public_key=credential_db.credential_public_key,
                credential_current_sign_count=credential_db.sign_count if verify_sign_count else -1,
                require_user_verification=user_verification is UserVerificationRequirement.REQUIRED,
            )
        except InvalidAuthenticationResponse:
            raise BadResponse()

        # --- Update db ---
        with transaction.atomic():
            credential_db = self.update_credential(
                cached_data, 
                credential, 
                credential_verified, 
                credential_db,
                verify_sign_count=verify_sign_count,
            )

        return credential_db

    def generate_registration_options(
        self,
        user_name: str,
        user_display_name: str | None,
        session_id: str,
        ceremony_id: str,
        user_id: str | int | None = None,
        other_info: str | int | None = None,
        *,
        timeout: int | None = None,
        attestation: AttestationConveyancePreference | None = None,
        authenticator_selection: AuthenticatorSelectionCriteria | None = None,
        supported_pub_key_algs: Sequence[COSEAlgorithmIdentifier] | None = None,
        hints: Sequence[PublicKeyCredentialHint] | None = None,
    ) -> PublicKeyCredentialCreationOptions:
        """Generate registration options and store the associated challenge.
        This does not raise an error if the provided user_id does not match any User in db.
        This deals with it as a preserved user_id about to be created atomically with WebAuthnCredential instance in a same transaction.

        Arg:
            user_id: must be User model's pk (request.user.id: MUST NOT be a user supplied value) or None. This will be hmac'd and served to the browser if present.
            timeout, attestation, authenticator_selection, supported_pub_key_algs, hints:
                Override the instance values when not None. authenticator_selection replaces
                the whole object (it is not merged). Pass hints=() to send no hints.

        Raises:
        """
        self._ensure_finalized()
        if not isinstance(user_name, str) or not user_name:
            raise InvalidArgument("user_name must be a non-empty str.")
        if user_display_name is not None and (not isinstance(user_display_name, str) or not user_display_name):
            raise InvalidArgument("user_display_name must be a non-empty str or None.")
        if not isinstance(session_id, str) or not session_id:
            raise InvalidArgument("session_id must be a non-empty str.")
        if not isinstance(ceremony_id, str) or not ceremony_id:
            raise InvalidArgument("ceremony_id must be a non-empty str.")

        user_id = self._normalize_user_id(user_id)
        other_info = self._normalize_other_info(other_info)

        timeout = self.timeout if timeout is None else self._normalize_timeout(timeout)
        attestation = self.attestation if attestation is None else self._normalize_attestation(attestation)
        authenticator_selection = (
            self.authenticator_selection if authenticator_selection is None
            else self._normalize_authenticator_selection(authenticator_selection)
        )
        supported_pub_key_algs = (
            self.supported_pub_key_algs if supported_pub_key_algs is None
            else self._normalize_supported_pub_key_algs(supported_pub_key_algs)
        )
        hints = self.hints if hints is None else self._normalize_hints(hints)

        exclude_credentials = None
        if user_id is not None:
            try:
                credentials = (
                    self.credential_model.objects
                    .filter(user_id=user_id)
                    .only(
                        "credential_id",
                        "credential_type",
                        "authenticator_transports",
                    )
                )

                exclude_credentials = [credential.credential_descriptor for credential in credentials]
            except (ValueError, ValidationError) as e:
                raise InvalidArgument() from e

        # Hmac user_id to avoid exposing db user pk to browsers.
        user_id_hmac = hmac.digest(
            self.key,
            user_id.encode("utf-8"),
            hashlib.sha256
        ) if user_id is not None else None

        options = generate_registration_options(
            rp_id=self.rp_id,
            rp_name=self.rp_name,
            user_name=user_name,
            user_id=user_id_hmac,
            user_display_name=user_display_name,
            timeout=timeout,
            attestation=attestation,
            authenticator_selection=authenticator_selection,
            exclude_credentials=exclude_credentials or None,
            supported_pub_key_algs=list(supported_pub_key_algs),
            hints=list(hints) if hints is not None else None,
        )

        try:
            self.challenge_store.store_challenge(
                fernet=self.challenge_fernet,
                challenge_key=self._generate_challenge_key(session_id, ceremony_id),
                challenge=WebAuthnChallenge(
                    challenge=options.challenge,
                    ceremony_type=WebAuthnCeremonyType.REGISTRATION,
                    user_id=user_id,
                    other_info=other_info,
                ),
                expiry=timeout,
            )
        except StoreError as e:
            raise BadSession() from e

        return options

    def verify_registration_response(
        self,
        credential: str | dict[str, object] | RegistrationCredential,
        session_id: str,
        ceremony_id: str,
        activate_credential: bool = False,
        *,
        user_verification: UserVerificationRequirement | None = None,
        require_user_presence: bool | None = None,
        supported_pub_key_algs: Sequence[COSEAlgorithmIdentifier] | None = None,
        pem_root_certs_bytes_by_fmt: Mapping[AttestationFormat, Sequence[bytes]] | None = None,
    ) -> WebAuthnCredential:
        """Verify a registration credential and persist its credential model.

        The keyword arguments override the instance values when not None.
        Pass the same user_verification / supported_pub_key_algs as were given to
        generate_registration_options(). UV is enforced only if REQUIRED.
        """
        self._ensure_finalized()
        if isinstance(credential, (str, dict)):
            try:
                credential = parse_registration_credential_json(credential)
            except (InvalidRegistrationResponse, InvalidJSONStructure) as e:
                raise BadResponse() from e
        if not isinstance(credential, RegistrationCredential):
            raise BadResponse()
        if not isinstance(session_id, str) or not session_id:
            raise InvalidArgument("session_id must be a non-empty str.")
        if not isinstance(ceremony_id, str) or not ceremony_id:
            raise InvalidArgument("ceremony_id must be a non-empty str.")
        if type(activate_credential) is not bool:
            raise InvalidArgument("activate_credential must be a bool.")

        # Validate overrides before the challenge is consumed.
        user_verification = (
            self.user_verification if user_verification is None
            else self._normalize_user_verification(user_verification)
        )
        require_user_presence = (
            self.require_user_presence if require_user_presence is None
            else self._normalize_bool("require_user_presence", require_user_presence)
        )
        supported_pub_key_algs = (
            self.supported_pub_key_algs if supported_pub_key_algs is None
            else self._normalize_supported_pub_key_algs(supported_pub_key_algs)
        )
        pem_root_certs_bytes_by_fmt = (
            self.pem_root_certs_bytes_by_fmt if pem_root_certs_bytes_by_fmt is None
            else self._normalize_pem_root_certs(pem_root_certs_bytes_by_fmt)
        )

        try:
            cached_data = self.challenge_store.pop_challenge(fernet=self.challenge_fernet, challenge_key=self._generate_challenge_key(session_id, ceremony_id))
            if (cached_data is None or cached_data.ceremony_type != WebAuthnCeremonyType.REGISTRATION):
                raise BadSession()
        except StoreError as e:
            raise BadSession() from e

        try:
            credential_verified = verify_registration_response(
                credential=credential,
                expected_challenge=cached_data.challenge,
                expected_rp_id=self.rp_id,
                expected_origin=self._origin,
                require_user_presence=require_user_presence,
                require_user_verification=user_verification is UserVerificationRequirement.REQUIRED,
                supported_pub_key_algs=list(supported_pub_key_algs),
                pem_root_certs_bytes_by_fmt=(
                    {fmt: list(certs) for fmt, certs in pem_root_certs_bytes_by_fmt.items()}
                    if pem_root_certs_bytes_by_fmt is not None else None
                ),
            )
        except InvalidRegistrationResponse as e:
            raise BadResponse() from e

        # --- update db ---
        with transaction.atomic():
            credential_db = self.create_credential(cached_data, credential, credential_verified, activate_credential)

        return credential_db