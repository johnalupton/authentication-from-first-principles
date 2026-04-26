# oidc/jwt.py

import base64
import hashlib
import hmac
import json
from typing import Any

from django.conf import settings


def base64url_encode(data: bytes) -> str:
    """
    Encode bytes using unpadded Base64URL encoding.

    :param data: The bytes to encode.
    :type data: bytes
    :returns: The unpadded Base64URL-encoded value.
    :rtype: str
    """

    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def base64url_decode(value: str) -> bytes:
    """
    Decode an unpadded Base64URL-encoded value.

    :param value: The unpadded Base64URL-encoded value.
    :type value: str
    :returns: The decoded bytes.
    :rtype: bytes
    """

    padding = "=" * (-len(value) % 4)

    return base64.urlsafe_b64decode(f"{value}{padding}")


def json_dumps_compact(value: dict[str, Any]) -> str:
    """
    Serialise a dictionary as compact JSON.

    :param value: The dictionary to serialise.
    :type value: dict[str, Any]
    :returns: The compact JSON string.
    :rtype: str
    """

    return json.dumps(
        value,
        separators=(",", ":"),
        sort_keys=True,
    )


def sign_hs256(message: str) -> str:
    """
    Sign a JWT message using HMAC-SHA256.

    :param message: The JWT signing input.
    :type message: str
    :returns: The unpadded Base64URL-encoded signature.
    :rtype: str
    """

    signature = hmac.new(
        key=settings.SECRET_KEY.encode("utf-8"),
        msg=message.encode("ascii"),
        digestmod=hashlib.sha256,
    ).digest()

    return base64url_encode(data=signature)


def encode_jwt(payload: dict[str, Any]) -> str:
    """
    Encode and sign a JWT using HS256.

    :param payload: The JWT payload claims.
    :type payload: dict[str, Any]
    :returns: The signed JWT.
    :rtype: str
    """

    header = {
        "alg": "HS256",
        "typ": "JWT",
    }

    encoded_header = base64url_encode(
        data=json_dumps_compact(value=header).encode("utf-8"),
    )
    encoded_payload = base64url_encode(
        data=json_dumps_compact(value=payload).encode("utf-8"),
    )

    signing_input = f"{encoded_header}.{encoded_payload}"
    signature = sign_hs256(message=signing_input)

    return f"{signing_input}.{signature}"


def decode_jwt_without_verification(token: str) -> dict[str, Any]:
    """
    Decode a JWT payload without verifying its signature.

    This is useful for displaying the token structure in the demo, but it must
    not be used as a trust decision.

    :param token: The raw JWT.
    :type token: str
    :returns: The decoded JWT payload claims.
    :rtype: dict[str, Any]
    :raises ValueError: If the token does not have three JWT segments.
    """

    parts = token.split(".")

    if len(parts) != 3:
        raise ValueError("JWT must contain exactly three segments.")

    payload_bytes = base64url_decode(value=parts[1])
    payload = json.loads(payload_bytes.decode("utf-8"))

    if not isinstance(payload, dict):
        raise ValueError("JWT payload must be a JSON object.")

    return payload


def verify_jwt_signature(token: str) -> bool:
    """
    Verify a JWT HS256 signature.

    :param token: The raw JWT.
    :type token: str
    :returns: ``True`` if the JWT signature is valid.
    :rtype: bool
    """

    parts = token.split(".")

    if len(parts) != 3:
        return False

    signing_input = f"{parts[0]}.{parts[1]}"
    expected_signature = sign_hs256(message=signing_input)

    return hmac.compare_digest(expected_signature, parts[2])
