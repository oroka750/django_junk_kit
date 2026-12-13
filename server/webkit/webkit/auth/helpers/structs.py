from __future__ import annotations

import json

from enum import StrEnum
from dataclasses import dataclass
from typing import Any, Self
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
