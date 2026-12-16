from __future__ import annotations

import json, math

from enum import IntFlag, StrEnum
from dataclasses import dataclass
from typing import Any, Callable, Self
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

from .exceptions import InvalidArgument


class WebAuthnCeremonyType(StrEnum):
    AUTHENTICATION = "authentication"
    REGISTRATION = "registration"


@dataclass
class WebAuthnChallenge:
    """Represents a temporary WebAuthn ceremony challenge stored in ephemeral cache.

    Binds the generated cryptographic challenge to an optional target user ID
    and optional ceremony context metadata (e.g. OIDC sub claim, temporary session token).

    Attributes:
        ceremony_type: The name of ceremony. Must be an instance of WebAuthnCeremonyType.
        challenge: The raw cryptographic challenge bytes.
        user_id: Optional user identifier. None for discoverable authentication.
        other_info: Optional additional ceremony metadata string.
    """

    challenge: bytes
    ceremony_type: WebAuthnCeremonyType
    user_id: str | None = None
    other_info: str | None = None

    def __post_init__(self) -> None:
        """Validates challenge bytes and optional metadata fields.

        Raises:
            InvalidArgument: If challenge is not non-empty bytes, or user_id/other_info are invalid.
        """
        if not isinstance(self.challenge, bytes) or not self.challenge:
            raise InvalidArgument("challenge must be a non-empty bytes.")

        if not isinstance(self.ceremony_type, WebAuthnCeremonyType):
            raise InvalidArgument("ceremony_type must be an instance of CeremonyType.")

        if self.user_id is not None and (not isinstance(self.user_id, str) or not self.user_id):
            raise InvalidArgument("user_id must be a non-empty str when provided.")

        if self.other_info is not None and (not isinstance(self.other_info, str) or not self.other_info):
            raise InvalidArgument("other_info must be a non-empty str when provided.")

    @classmethod
    def from_json(cls, json_val: str | bytes | bytearray | dict[str, Any]) -> Self:
        """Deserializes a challenge record from JSON string, bytes, or parsed dictionary.

        Args:
            json_val: JSON string, raw bytes (e.g. directly from Redis get), or dictionary.

        Returns:
            A reconstructed WebAuthnChallenge instance.

        Raises:
            InvalidArgument: If the JSON is malformed, missing required keys, or invalid types.
        """
        try:
            if isinstance(json_val, (str, bytes, bytearray)):
                json_val = json.loads(json_val)
            if not isinstance(json_val, dict):
                raise InvalidArgument("json_val must be a str, bytes, bytearray, or dict.")

            challenge = base64url_to_bytes(json_val["challenge"])
            ceremony_type = WebAuthnCeremonyType(json_val.get("ceremony_type"))
            user_id = json_val.get("user_id")
            other_info = json_val.get("other_info")
        except (ValueError, KeyError, TypeError) as e:
            raise InvalidArgument("json_val is malformed.") from e

        return cls(
            challenge=challenge,
            ceremony_type=ceremony_type,
            user_id=user_id,
            other_info=other_info,
        )

    def to_json(self) -> dict[str, str | None]:
        """Serializes the challenge record to a JSON-compatible dictionary.

        Returns:
            Dictionary with keys 'challenge', 'ceremony_type', 'user_id', and 'other_info'.
        """
        return {
            "challenge": bytes_to_base64url(self.challenge),
            "ceremony_type": self.ceremony_type.value,
            "user_id": self.user_id,
            "other_info": self.other_info,
        }


# ------------------------------------------
# FIDO Metadata Store
# ------------------------------------------

import base64
import binascii
import json
import math
import re
from dataclasses import dataclass, fields
from enum import Enum, StrEnum
from types import UnionType
from typing import Any, ClassVar, Self, Union, get_args, get_origin, get_type_hints

# --- Helpers ---

_AAGUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_AAID_RE = re.compile(r"^[0-9a-fA-F]{4}#[0-9a-fA-F]{4}$")
_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")


def _validate_base64(name: str, value: str) -> None:
    try:
        base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{name} must be valid base64") from None


def _validate_int(
    name: str,
    value: int | None,
    max_value: int,
    kind: str,
    optional: bool,
) -> None:
    if value is None:
        if optional:
            return
        raise TypeError(f"{name} must be int")
    if type(value) is not int:
        raise TypeError(f"{name} must be int")
    if not (0 <= value <= max_value):
        raise ValueError(f"{name} must be {kind} (0-{max_value})")


def _validate_ushort(name: str, value: int | None, *, optional: bool = False) -> None:
    _validate_int(name, value, 65535, "an unsigned short", optional)


def _validate_ulong(name: str, value: int | None, *, optional: bool = False) -> None:
    _validate_int(name, value, 4294967295, "an unsigned long", optional)


def _validate_octet(name: str, value: int | None, *, optional: bool = False) -> None:
    _validate_int(name, value, 255, "an octet", optional)


def _validate_double(
    name: str,
    value: float | int | None,
    *,
    optional: bool = False,
    maximum: float | None = None,
) -> None:
    if value is None:
        if optional:
            return
        raise TypeError(f"{name} must be int or float")
    if type(value) not in (float, int):
        raise TypeError(f"{name} must be int or float")
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite")
    if value < 0:
        raise ValueError(f"{name} must be >= 0")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}")


def _validate_instance_of(
    name: str,
    value: Any,
    instance_type: type,
    *,
    optional: bool = False,
    allow_empty: bool = False,
) -> None:
    if value is None:
        if optional:
            return
        raise TypeError(f"{name} must be {instance_type.__name__}")
    if not isinstance(value, instance_type):
        raise TypeError(f"{name} must be {instance_type.__name__}")
    if issubclass(instance_type, str) and not allow_empty and not value.strip():
        raise ValueError(f"{name} must not be empty")


def _validate_list_of(
    name: str,
    value: list[Any] | None,
    item_type: type,
    *,
    optional: bool = False,
    allow_empty: bool = False,
) -> None:
    if value is None:
        if optional:
            return
        raise TypeError(f"{name} must be list")
    if type(value) is not list:
        raise TypeError(f"{name} must be list")
    if not allow_empty and not value:
        raise ValueError(f"{name} must not be empty")
    for i, item in enumerate(value):
        if not isinstance(item, item_type):
            raise TypeError(f"{name}[{i}] must be {item_type.__name__}")
        if isinstance(item, str) and not item.strip():
            raise ValueError(f"{name}[{i}] must not be empty")


def _validate_dict_of(
    name: str,
    value: dict[str, Any] | None,
    item_type: type,
    *,
    optional: bool = False,
) -> None:
    if value is None:
        if optional:
            return
        raise TypeError(f"{name} must be dict")
    if type(value) is not dict:
        raise TypeError(f"{name} must be dict")
    if not value:
        raise ValueError(f"{name} must not be empty")
    for key, item in value.items():
        if type(key) is not str:
            raise TypeError(f"{name} keys must be str")
        if not isinstance(item, item_type):
            raise TypeError(f"{name}[{key!r}] must be {item_type.__name__}")
        if isinstance(item, str) and not item.strip():
            raise ValueError(f"{name}[{key!r}] must not be empty")


# --- JSON (de)serialization ---


class JsonModel:
    """Mixin converting a dataclass to/from the MDS JSON representation.

    Keys are camelCase by default; exceptions are listed in _JSON_KEY_OVERRIDES.
    Unknown keys are ignored (the spec says consumers SHOULD ignore them).
    JSON null is rejected (WebIDL members MUST NOT be null).
    to_json() omits unset (None) fields so omitted defaults are not materialised.
    Scalar type / range checks are left to each class's __post_init__.
    """
    __slots__ = ()
    _JSON_KEY_OVERRIDES: ClassVar[dict[str, str]] = {}

    @classmethod
    def from_json(cls, val: str | dict[str, Any]) -> Self:
        # --- Parse the input ---
        data = json.loads(val) if isinstance(val, str) else val
        if type(data) is not dict:
            raise TypeError(f"{cls.__name__} must be a JSON object")

        # --- Pick the fields present in the JSON (camelCase key -> field name) ---
        hints = get_type_hints(cls)
        kwargs: dict[str, Any] = {}
        pending: list[tuple[Any, Any, Any]] = []  # (container, key or index, expected type)
        for f in fields(cls):
            head, *rest = f.name.split("_")
            key = cls._JSON_KEY_OVERRIDES.get(f.name, head + "".join(p.capitalize() for p in rest))
            if key not in data:
                continue
            if data[key] is None:
                raise ValueError(f"{cls.__name__}.{key} must not be null")
            kwargs[f.name] = data[key]
            pending.append((kwargs, f.name, hints[f.name]))

        # --- Convert values by expected type (iterative; nested models call from_json) ---
        while pending:
            container, index, tp = pending.pop()
            value = container[index]
            origin = get_origin(tp)

            # X | None -> X
            if origin in (Union, UnionType):
                tp = next(a for a in get_args(tp) if a is not type(None))
                origin = get_origin(tp)

            if origin is list:
                if type(value) is not list:
                    raise TypeError(f"{cls.__name__}: expected a JSON array")
                container[index] = items = list(value)  # copy: never mutate the input
                pending.extend((items, i, get_args(tp)[0]) for i in range(len(items)))
            elif origin is dict:
                if type(value) is not dict:
                    raise TypeError(f"{cls.__name__}: expected a JSON object")
                container[index] = dict(value)
            elif isinstance(tp, type) and issubclass(tp, JsonModel):
                if type(value) is not dict:
                    raise TypeError(f"{tp.__name__} must be a JSON object")
                container[index] = tp.from_json(value)
            elif isinstance(tp, type) and issubclass(tp, Enum):
                container[index] = tp(value)
            # anything else (str / int / float / bool / Any): keep as is

        # --- Construct (runs __post_init__ validation) ---
        return cls(**kwargs)

    def to_json(self) -> dict[str, Any]:
        # --- Collect set fields under their JSON keys ---
        out: dict[str, Any] = {}
        for f in fields(self):
            value = getattr(self, f.name)
            if value is None:
                continue
            head, *rest = f.name.split("_")
            key = self._JSON_KEY_OVERRIDES.get(f.name, head + "".join(p.capitalize() for p in rest))
            out[key] = value

        # --- Serialise: nested models via their own to_json, enums as their values ---
        return json.loads(json.dumps(out, default=lambda o: o.to_json()))


# --- Common Specs (https://fidoalliance.org/specs/common-specs/fido-registry-v2.3-ps-20260105.html) ---


class UserVerificationMethod(StrEnum):
    PRESENCE_INTERNAL = "presence_internal"
    FINGERPRINT_INTERNAL = "fingerprint_internal"
    PASSCODE_INTERNAL = "passcode_internal"
    VOICEPRINT_INTERNAL = "voiceprint_internal"
    FACEPRINT_INTERNAL = "faceprint_internal"
    LOCATION_INTERNAL = "location_internal"
    EYEPRINT_INTERNAL = "eyeprint_internal"
    PATTERN_INTERNAL = "pattern_internal"
    HANDPRINT_INTERNAL = "handprint_internal"
    PASSCODE_EXTERNAL = "passcode_external"
    PATTERN_EXTERNAL = "pattern_external"
    NONE = "none"  # "all" is intentionally excluded (not allowed in MDS)


class KeyProtection(StrEnum):
    SOFTWARE = "software"
    HARDWARE = "hardware"
    TEE = "tee"
    SECURE_ELEMENT = "secure_element"
    REMOTE_HANDLE = "remote_handle"
    SYNC_FABRIC = "sync_fabric"


class MatcherProtection(StrEnum):
    SOFTWARE = "software"
    TEE = "tee"
    ON_CHIP = "on_chip"


class AttachmentHint(StrEnum):
    INTERNAL = "internal"
    EXTERNAL = "external"
    WIRED = "wired"
    WIRELESS = "wireless"
    NFC = "nfc"
    BLUETOOTH = "bluetooth"
    NETWORK = "network"
    READY = "ready"
    WIFI_DIRECT = "wifi_direct"
    SMART_CARD = "smart-card"


class TcDisplay(StrEnum):
    ANY = "any"
    PRIVILEGED_SOFTWARE = "privileged_software"
    TEE = "tee"
    HARDWARE = "hardware"
    REMOTE = "remote"


class AuthenticationAlgorithm(StrEnum):
    SECP256R1_ECDSA_SHA256_RAW = "secp256r1_ecdsa_sha256_raw"
    SECP256R1_ECDSA_SHA256_DER = "secp256r1_ecdsa_sha256_der"
    RSASSA_PSS_SHA256_RAW = "rsassa_pss_sha256_raw"
    RSASSA_PSS_SHA256_DER = "rsassa_pss_sha256_der"
    SECP256K1_ECDSA_SHA256_RAW = "secp256k1_ecdsa_sha256_raw"
    SECP256K1_ECDSA_SHA256_DER = "secp256k1_ecdsa_sha256_der"
    RSA_EMSA_PKCS1_SHA256_RAW = "rsa_emsa_pkcs1_sha256_raw"
    RSA_EMSA_PKCS1_SHA256_DER = "rsa_emsa_pkcs1_sha256_der"
    RSASSA_PKCSV15_SHA256_RAW = "rsassa_pkcsv15_sha256_raw"
    RSASSA_PKCSV15_SHA384_RAW = "rsassa_pkcsv15_sha384_raw"
    RSASSA_PKCSV15_SHA512_RAW = "rsassa_pkcsv15_sha512_raw"
    RSASSA_PKCSV15_SHA1_RAW = "rsassa_pkcsv15_sha1_raw"
    SECP384R1_ECDSA_SHA384_RAW = "secp384r1_ecdsa_sha384_raw"
    SECP521R1_ECDSA_SHA512_RAW = "secp521r1_ecdsa_sha512_raw"
    RSASSA_PSS_SHA384_RAW = "rsassa_pss_sha384_raw"
    RSASSA_PSS_SHA512_RAW = "rsassa_pss_sha512_raw"
    ED25519_EDDSA_SHA512_RAW = "ed25519_eddsa_sha512_raw"
    ED448_EDDSA_SHA512_RAW = "ed448_eddsa_sha512_raw"
    SM2_SM3_RAW = "sm2_sm3_raw"


class PublicKeyRepresentationFormat(StrEnum):
    ECC_X962_RAW = "ecc_x962_raw"
    ECC_X962_DER = "ecc_x962_der"
    RSA_2048_RAW = "rsa_2048_raw"
    RSA_2048_DER = "rsa_2048_der"
    COSE = "cose"


class AttestationType(StrEnum):
    BASIC_FULL = "basic_full"
    BASIC_SURROGATE = "basic_surrogate"
    ECDAA = "ecdaa"
    ATTCA = "attca"
    ANONCA = "anonca"
    NONE = "none"


# --- MDS Specs (https://fidoalliance.org/specs/mds/fido-metadata-statement-v3.1.1-ps-20260105.html) ---


class ProtocolFamily(StrEnum):
    UAF = "uaf"
    U2F = "u2f"
    FIDO2 = "fido2"


class MultiDeviceCredentialSupport(StrEnum):
    UNSUPPORTED = "unsupported"
    EXPLICIT = "explicit"
    IMPLICIT = "implicit"


@dataclass(frozen=True, slots=True)
class Version(JsonModel):
    major: int
    minor: int

    def __post_init__(self) -> None:
        _validate_ushort("major", self.major)
        _validate_ushort("minor", self.minor)


@dataclass(frozen=True, slots=True)
class CodeAccuracyDescriptor(JsonModel):
    base: int
    min_length: int
    max_retries: int | None = None
    block_slowdown: int | None = None

    def __post_init__(self) -> None:
        _validate_ushort("base", self.base)
        _validate_ushort("min_length", self.min_length)
        _validate_ushort("max_retries", self.max_retries, optional=True)
        _validate_ushort("block_slowdown", self.block_slowdown, optional=True)


@dataclass(frozen=True, slots=True)
class BiometricAccuracyDescriptor(JsonModel):
    _JSON_KEY_OVERRIDES: ClassVar[dict[str, str]] = {
        "self_attested_frr": "selfAttestedFRR",
        "self_attested_far": "selfAttestedFAR",
        "iapar_threshold": "iAPARThreshold",
    }

    self_attested_frr: float | None = None
    self_attested_far: float | None = None
    iapar_threshold: float | None = None
    max_templates: int | None = None
    max_retries: int | None = None
    block_slowdown: int | None = None

    def __post_init__(self) -> None:
        if all(value is None for value in (
                self.self_attested_frr,
                self.self_attested_far,
                self.iapar_threshold,
                self.max_templates,
                self.max_retries,
                self.block_slowdown,
        )):
            raise ValueError("At least one field must be specified")

        # FRR / FAR are fractions (10% -> 0.1). IAPAR threshold: spec allows any number.
        _validate_double("self_attested_frr", self.self_attested_frr, optional=True, maximum=1)
        _validate_double("self_attested_far", self.self_attested_far, optional=True, maximum=1)
        _validate_double("iapar_threshold", self.iapar_threshold, optional=True)
        _validate_ushort("max_templates", self.max_templates, optional=True)
        _validate_ushort("max_retries", self.max_retries, optional=True)
        _validate_ushort("block_slowdown", self.block_slowdown, optional=True)


@dataclass(frozen=True, slots=True)
class PatternAccuracyDescriptor(JsonModel):
    min_complexity: int
    max_retries: int | None = None
    block_slowdown: int | None = None

    def __post_init__(self) -> None:
        _validate_ulong("min_complexity", self.min_complexity)
        _validate_ushort("max_retries", self.max_retries, optional=True)
        _validate_ushort("block_slowdown", self.block_slowdown, optional=True)


@dataclass(frozen=True, slots=True)
class VerificationMethodDescriptor(JsonModel):
    user_verification_method: UserVerificationMethod
    ca_desc: CodeAccuracyDescriptor | None = None
    ba_desc: BiometricAccuracyDescriptor | None = None
    pa_desc: PatternAccuracyDescriptor | None = None

    def __post_init__(self) -> None:
        _validate_instance_of("user_verification_method", self.user_verification_method, UserVerificationMethod)
        _validate_instance_of("ca_desc", self.ca_desc, CodeAccuracyDescriptor, optional=True)
        _validate_instance_of("ba_desc", self.ba_desc, BiometricAccuracyDescriptor, optional=True)
        _validate_instance_of("pa_desc", self.pa_desc, PatternAccuracyDescriptor, optional=True)


@dataclass(frozen=True, slots=True)
class RGBPaletteEntry(JsonModel):
    r: int
    g: int
    b: int

    def __post_init__(self) -> None:
        _validate_ushort("r", self.r)
        _validate_ushort("g", self.g)
        _validate_ushort("b", self.b)


_PNG_VALID_BIT_DEPTHS = {
    0: {1, 2, 4, 8, 16},
    2: {8, 16},
    3: {1, 2, 4, 8},
    4: {8, 16},
    6: {8, 16},
}


@dataclass(frozen=True, slots=True)
class DisplayPNGCharacteristicsDescriptor(JsonModel):
    width: int
    height: int
    bit_depth: int
    color_type: int
    compression: int
    filter: int
    interlace: int
    plte: list[RGBPaletteEntry] | None = None

    def __post_init__(self) -> None:
        _validate_ulong("width", self.width)
        _validate_ulong("height", self.height)
        _validate_octet("bit_depth", self.bit_depth)
        _validate_octet("color_type", self.color_type)
        _validate_octet("compression", self.compression)
        _validate_octet("filter", self.filter)
        _validate_octet("interlace", self.interlace)
        _validate_list_of("plte", self.plte, RGBPaletteEntry, optional=True)

        if self.width == 0:
            raise ValueError("width must be > 0")
        if self.height == 0:
            raise ValueError("height must be > 0")
        if self.compression != 0:
            raise ValueError("compression must be 0")
        if self.filter != 0:
            raise ValueError("filter must be 0")
        if self.interlace not in (0, 1):
            raise ValueError("interlace must be 0 or 1")
        if self.plte is not None and len(self.plte) > 256:
            raise ValueError("plte must contain at most 256 entries")

        if self.color_type not in _PNG_VALID_BIT_DEPTHS:
            raise ValueError("invalid color_type")
        if self.bit_depth not in _PNG_VALID_BIT_DEPTHS[self.color_type]:
            raise ValueError("invalid bit_depth for color_type")

        if self.color_type == 3:
            if self.plte is None:
                raise ValueError("plte is required for indexed-color")
            if len(self.plte) > 2 ** self.bit_depth:
                raise ValueError("plte exceeds the range allowed by bit_depth")
        elif self.color_type in (0, 4) and self.plte is not None:
            raise ValueError("plte is not allowed for this color_type")


class EcdaaG1Curve(StrEnum):
    BN_P256 = "BN_P256"
    BN_P638 = "BN_P638"
    BN_ISOP256 = "BN_ISOP256"
    BN_ISOP512 = "BN_ISOP512"


@dataclass(frozen=True, slots=True)
class EcdaaTrustAnchor(JsonModel):
    X: str
    Y: str
    c: str
    sx: str
    sy: str
    G1Curve: EcdaaG1Curve

    def __post_init__(self) -> None:
        for name in ("X", "Y", "c", "sx", "sy"):
            _validate_instance_of(name, getattr(self, name), str)
        _validate_instance_of("G1Curve", self.G1Curve, EcdaaG1Curve)


@dataclass(frozen=True, slots=True)
class ExtensionDescriptor(JsonModel):
    _JSON_KEY_OVERRIDES: ClassVar[dict[str, str]] = {"fail_if_unknown": "fail_if_unknown"}

    id: str
    fail_if_unknown: bool
    tag: int | None = None
    data: str | None = None

    def __post_init__(self) -> None:
        _validate_instance_of("id", self.id, str)
        _validate_instance_of("fail_if_unknown", self.fail_if_unknown, bool)
        _validate_ushort("tag", self.tag, optional=True)
        _validate_instance_of("data", self.data, str, optional=True, allow_empty=True)


@dataclass(frozen=True, slots=True, kw_only=True)
class MetadataStatement(JsonModel):
    """
    FIDO Metadata Statement v3.1.1
    https://fidoalliance.org/specs/mds/fido-metadata-statement-v3.1.1-ps-20260105.html#sctn-md-keys
    """

    _JSON_KEY_OVERRIDES: ClassVar[dict[str, str]] = {
        "tc_display_png_characteristics": "tcDisplayPNGCharacteristics",
        "cx_config_url": "cxConfigURL",
    }

    legal_header: str
    aaid: str | None = None
    aaguid: str | None = None
    attestation_certificate_key_identifiers: list[str] | None = None
    friendly_names: dict[str, str] | None = None
    description: str
    alternative_descriptions: dict[str, str] | None = None
    authenticator_version: int
    protocol_family: ProtocolFamily
    schema: int
    upv: list[Version]
    authentication_algorithms: list[AuthenticationAlgorithm]
    public_key_alg_and_encodings: list[PublicKeyRepresentationFormat]
    attestation_types: list[AttestationType]
    user_verification_details: list[list[VerificationMethodDescriptor]] | None = None
    key_protection: list[KeyProtection]
    is_key_restricted: bool | None = None
    is_fresh_user_verification_required: bool | None = None
    matcher_protection: list[MatcherProtection]
    crypto_strength: int | None = None
    attachment_hint: list[AttachmentHint] | None = None
    tc_display: list[TcDisplay]
    tc_display_content_type: str | None = None
    tc_display_png_characteristics: list[DisplayPNGCharacteristicsDescriptor] | None = None
    attestation_root_certificates: list[str]
    ecdaa_trust_anchors: list[EcdaaTrustAnchor] | None = None
    icon: str | None = None
    icon_dark: str | None = None
    provider_logo_light: str | None = None
    provider_logo_dark: str | None = None
    supported_extensions: list[ExtensionDescriptor] | None = None
    multi_device_credential_support: MultiDeviceCredentialSupport | None = None
    authenticator_get_info: dict[str, Any] | None = None
    cx_config_url: str | None = None

    def __post_init__(self) -> None:
        # --- Types ---
        _validate_instance_of("legal_header", self.legal_header, str)
        _validate_instance_of("aaid", self.aaid, str, optional=True)
        _validate_instance_of("aaguid", self.aaguid, str, optional=True)
        _validate_list_of("attestation_certificate_key_identifiers", self.attestation_certificate_key_identifiers, str, optional=True)
        _validate_dict_of("friendly_names", self.friendly_names, str, optional=True)
        _validate_instance_of("description", self.description, str)
        _validate_dict_of("alternative_descriptions", self.alternative_descriptions, str, optional=True)
        _validate_ulong("authenticator_version", self.authenticator_version)
        _validate_instance_of("protocol_family", self.protocol_family, ProtocolFamily)
        _validate_ushort("schema", self.schema)
        _validate_list_of("upv", self.upv, Version)
        _validate_list_of("authentication_algorithms", self.authentication_algorithms, AuthenticationAlgorithm)
        _validate_list_of("public_key_alg_and_encodings", self.public_key_alg_and_encodings, PublicKeyRepresentationFormat)
        _validate_list_of("attestation_types", self.attestation_types, AttestationType)
        _validate_list_of("user_verification_details", self.user_verification_details, list, optional=True)
        _validate_list_of("key_protection", self.key_protection, KeyProtection)
        _validate_instance_of("is_key_restricted", self.is_key_restricted, bool, optional=True)
        _validate_instance_of("is_fresh_user_verification_required", self.is_fresh_user_verification_required, bool, optional=True)
        _validate_list_of("matcher_protection", self.matcher_protection, MatcherProtection)
        _validate_ushort("crypto_strength", self.crypto_strength, optional=True)
        _validate_list_of("attachment_hint", self.attachment_hint, AttachmentHint, optional=True)
        _validate_list_of("tc_display", self.tc_display, TcDisplay, allow_empty=True)
        _validate_instance_of("tc_display_content_type", self.tc_display_content_type, str, optional=True)
        _validate_list_of("tc_display_png_characteristics", self.tc_display_png_characteristics, DisplayPNGCharacteristicsDescriptor, optional=True)
        _validate_list_of("attestation_root_certificates", self.attestation_root_certificates, str, allow_empty=True)
        _validate_list_of("ecdaa_trust_anchors", self.ecdaa_trust_anchors, EcdaaTrustAnchor, optional=True)
        _validate_instance_of("icon", self.icon, str, optional=True)
        _validate_instance_of("icon_dark", self.icon_dark, str, optional=True)
        _validate_instance_of("provider_logo_light", self.provider_logo_light, str, optional=True)
        _validate_instance_of("provider_logo_dark", self.provider_logo_dark, str, optional=True)
        _validate_list_of("supported_extensions", self.supported_extensions, ExtensionDescriptor, optional=True)
        _validate_instance_of("multi_device_credential_support", self.multi_device_credential_support, MultiDeviceCredentialSupport, optional=True)
        _validate_instance_of("authenticator_get_info", self.authenticator_get_info, dict, optional=True)
        _validate_instance_of("cx_config_url", self.cx_config_url, str, optional=True)

        if self.user_verification_details is not None:
            for i, methods in enumerate(self.user_verification_details):
                _validate_list_of(f"user_verification_details[{i}]", methods, VerificationMethodDescriptor)

        # --- Single-field rules ---
        if self.schema != 3:
            raise ValueError("schema must be 3")

        if self.aaid is not None and not _AAID_RE.fullmatch(self.aaid):
            raise ValueError("aaid must match XXXX#XXXX")
        if self.aaguid is not None and not _AAGUID_RE.fullmatch(self.aaguid):
            raise ValueError("aaguid must be a valid UUID string")

        if self.attestation_certificate_key_identifiers is not None:
            for i, value in enumerate(self.attestation_certificate_key_identifiers):
                if not _HEX_40_RE.fullmatch(value):
                    raise ValueError(
                        f"attestation_certificate_key_identifiers[{i}] must be 40 lowercase hex characters"
                    )

        if self.friendly_names is not None and "en-US" not in self.friendly_names:
            raise ValueError("friendly_names must contain 'en-US'")

        if not self.description.isascii():
            raise ValueError("description must contain only ASCII characters")
        if len(self.description) > 200:
            raise ValueError("description must not exceed 200 characters")

        if self.alternative_descriptions is not None:
            for language, text in self.alternative_descriptions.items():
                if len(text) > 200:
                    raise ValueError(f"alternative_descriptions[{language!r}] must not exceed 200 characters")

        for i, certificate in enumerate(self.attestation_root_certificates):
            _validate_base64(f"attestation_root_certificates[{i}]", certificate)

        # --- Combination rules ---
        if self.protocol_family is ProtocolFamily.UAF:
            if self.aaid is None:
                raise ValueError("aaid is required for UAF authenticators")
            if self.aaguid is not None:
                raise ValueError("aaguid must not be set for UAF authenticators")
        elif self.protocol_family is ProtocolFamily.FIDO2:
            if self.aaguid is None:
                raise ValueError("aaguid is required for FIDO2 authenticators")
            if self.aaid is not None:
                raise ValueError("aaid must not be set for FIDO2 authenticators")

        if self.aaid is None and self.aaguid is None and not self.attestation_certificate_key_identifiers:
            raise ValueError("attestation_certificate_key_identifiers is required when neither aaid nor aaguid is set")

        if (AttestationType.ECDAA in self.attestation_types) != (self.ecdaa_trust_anchors is not None):
            raise ValueError("ecdaa_trust_anchors must be present if and only if attestation_types includes ECDAA")

        if set(self.attestation_types) == {AttestationType.BASIC_SURROGATE} and self.attestation_root_certificates:
            raise ValueError("attestation_root_certificates must be empty when only surrogate basic attestation is supported")

        if self.tc_display:
            if self.tc_display_content_type is None:
                raise ValueError("tc_display_content_type is required when tc_display is non-empty")
            if TcDisplay.ANY not in self.tc_display:
                raise ValueError("tc_display must include 'any' when non-empty")

        if self.tc_display_content_type == "image/png" and self.tc_display_png_characteristics is None:
            raise ValueError("tc_display_png_characteristics is required when tc_display_content_type is image/png")

        if self.protocol_family in (ProtocolFamily.UAF, ProtocolFamily.U2F) and self.authenticator_get_info is not None:
            raise ValueError("authenticator_get_info is not supported for UAF / U2F authenticators")

        # --- Registry exclusivity rules ---
        kp = set(self.key_protection)

        if KeyProtection.SOFTWARE in kp and kp & {KeyProtection.HARDWARE, KeyProtection.TEE, KeyProtection.SECURE_ELEMENT}:
            raise ValueError("software must not be combined with hardware, tee, or secure_element")
        if KeyProtection.TEE in kp and KeyProtection.SECURE_ELEMENT in kp:
            raise ValueError("tee and secure_element must not be combined")
        if KeyProtection.REMOTE_HANDLE in kp and len(kp) < 2:
            raise ValueError("remote_handle must be combined with another key protection type")
        if KeyProtection.SYNC_FABRIC in kp and self.multi_device_credential_support in (
            None,
            MultiDeviceCredentialSupport.UNSUPPORTED,
        ):
            raise ValueError("multi_device_credential_support must be explicit or implicit when sync_fabric is set")

        if self.attachment_hint is not None:
            ah = set(self.attachment_hint)
            if AttachmentHint.INTERNAL in ah and len(ah) > 1:
                raise ValueError("internal must not be combined with other attachment hints")
            if AttachmentHint.EXTERNAL in ah and len(ah) < 2:
                raise ValueError("external must be combined with another attachment hint")

        if len(set(self.tc_display) & {TcDisplay.PRIVILEGED_SOFTWARE, TcDisplay.TEE, TcDisplay.HARDWARE}) > 1:
            raise ValueError("privileged_software, tee, and hardware are mutually exclusive")