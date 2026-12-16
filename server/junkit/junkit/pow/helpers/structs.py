import json

from dataclasses import dataclass
from enum import Enum
from typing import Self

from .exceptions import InvalidArgument, Malformed
from .converters import base64url_to_bytes, bytes_to_base64url

class HashAlgorithm(Enum):
    SHA256 = 1
    SHA512 = 2

@dataclass
class PowOptions:
    challenge: bytes
    nonceMinSize: int
    nonceMaxSize: int
    difficulty: int
    timein: int     # Signer.min_age
    timeout: int    # Signer.max_age
    signingTime: int
    algorithm: HashAlgorithm
    signature: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.challenge, bytes) or not self.challenge:
            raise InvalidArgument("challenge must be non-empty bytes.")
        if type(self.nonceMinSize) is not int or not 0 < self.nonceMinSize < 8:
            raise InvalidArgument("nonceMinSize must be an integer between 1 and 7.")
        if (
            type(self.nonceMaxSize) is not int
            or self.nonceMaxSize <= self.nonceMinSize
            or self.nonceMaxSize >= 9
        ):
            raise InvalidArgument("nonceMaxSize must be an integer greater than nonceMinSize and less than 9.")
        if not isinstance(self.algorithm, HashAlgorithm):
            raise InvalidArgument("algorithm must be a HashAlgorithm.")
        if type(self.difficulty) is not int or not 0 < self.difficulty <= (256 if self.algorithm is HashAlgorithm.SHA256 else 512):
            raise InvalidArgument("difficulty must be a positive integer within the algorithm's digest size.")
        if type(self.timeout) is not int or not (0 < self.timeout < 604800):
            raise InvalidArgument("timeout must be a positive integer less than 604800.")
        if type(self.timein) is not int or not (0 <= self.timein < self.timeout):
            raise InvalidArgument("timein must be a non-negative integer less than timeout.")
        if type(self.signingTime) is not int or self.signingTime < 0:
            raise InvalidArgument("signingTime must be a non-negative integer.")
        if not isinstance(self.signature, bytes) or not self.signature:
            raise InvalidArgument("signature must be non-empty bytes.")

    @classmethod
    def from_json(cls, pow_options_json: str | dict) -> Self:
        if isinstance(pow_options_json, str):
            try:
                pow_options_json = json.loads(pow_options_json)
            except (json.JSONDecodeError, RecursionError):
                raise Malformed()

        if not isinstance(pow_options_json, dict):
            raise Malformed()

        try:
            return cls(
                challenge = base64url_to_bytes(pow_options_json['challenge']),
                nonceMinSize = pow_options_json['nonceMinSize'],
                nonceMaxSize = pow_options_json['nonceMaxSize'],
                difficulty = pow_options_json['difficulty'],
                timein = pow_options_json['timein'],
                timeout = pow_options_json['timeout'],
                signingTime = pow_options_json['signingTime'],
                algorithm = HashAlgorithm(pow_options_json['algorithm']),
                signature = base64url_to_bytes(pow_options_json['signature'])
            )
        except (KeyError, ValueError, TypeError, InvalidArgument, Malformed):
            raise Malformed()

    def to_json(self) -> dict[str, str | int]:
        return {
            "challenge": bytes_to_base64url(self.challenge),
            "nonceMinSize": self.nonceMinSize,
            "nonceMaxSize": self.nonceMaxSize,
            "difficulty": self.difficulty,
            "timein": self.timein,
            "timeout": self.timeout,
            "signingTime": self.signingTime,
            "algorithm": self.algorithm.value,
            "signature": bytes_to_base64url(self.signature),
        }

class PowRequestStatusCode(Enum):
    SUGGESTED = 200
    EXHAUSTED = 201
    REQUIRED = 400


@dataclass
class PowRequest:
    options: PowOptions
    status: PowRequestStatusCode

    def __post_init__(self) -> None:
        if not isinstance(self.options, PowOptions):
            raise InvalidArgument("options must be a PowOptions instance.")
        if not isinstance(self.status, PowRequestStatusCode):
            raise InvalidArgument("status must be a PowRequestStatusCode.")

    @classmethod
    def from_json(cls, pow_request_json: str | dict) -> Self:
        if isinstance(pow_request_json, str):
            try:
                pow_request_json = json.loads(pow_request_json)
            except (json.JSONDecodeError, RecursionError):
                raise Malformed()

        if not isinstance(pow_request_json, dict):
            raise Malformed()

        try:
            pow_options_json = pow_request_json['options']
            return cls(
                options = PowOptions.from_json(pow_options_json),
                status = PowRequestStatusCode(pow_request_json['status'])
            )
        except (KeyError, ValueError, TypeError, InvalidArgument, Malformed):
            raise Malformed()

    def to_json(self) -> dict[str, dict[str, str | int] | int]:
        return {
            'options': self.options.to_json(),
            'status': self.status.value
        }


@dataclass
class PowResponse:
    options: PowOptions
    nonce: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.options, PowOptions):
            raise InvalidArgument("options must be a PowOptions instance.")
        if not isinstance(self.nonce, bytes) or not self.nonce:
            raise InvalidArgument("nonce must be non-empty bytes.")

    @classmethod
    def from_json(cls, pow_response_json: str | dict) -> Self:
        if isinstance(pow_response_json, str):
            try:
                pow_response_json = json.loads(pow_response_json)
            except (json.JSONDecodeError, RecursionError):
                raise Malformed()

        if not isinstance(pow_response_json, dict):
            raise Malformed()

        try:
            pow_options_json = pow_response_json['options']

            return cls(
                options = PowOptions.from_json(pow_options_json),
                nonce = base64url_to_bytes(pow_response_json['nonce'])
            )
        except (KeyError, ValueError, TypeError, InvalidArgument, Malformed):
            raise Malformed()


    def to_json(self) -> dict[str, dict[str, str | int] | str]:
        return {
            'options': self.options.to_json(),
            'nonce': bytes_to_base64url(self.nonce)
        }