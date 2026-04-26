# oidc/crypto.py

import hashlib
import hmac
import secrets

from django.conf import settings

CLIENT_ID_BYTES = 32
CLIENT_SECRET_BYTES = 48
AUTHORISATION_STATE_BYTES = 32
AUTHORISATION_CODE_BYTES = 32
NONCE_BYTES = 32
ACCESS_TOKEN_BYTES = 48


def generate_urlsafe_value(byte_count: int) -> str:
    """
    Generate a URL-safe random value.

    :param byte_count: The number of random bytes to use before URL-safe
        encoding.
    :type byte_count: int
    :returns: A URL-safe random value.
    :rtype: str
    :raises ValueError: If ``byte_count`` is less than one.
    """

    if byte_count < 1:
        raise ValueError("byte_count must be greater than zero.")

    return secrets.token_urlsafe(byte_count)


def hash_oidc_value(value: str) -> str:
    """
    Hash an OIDC bearer-style value for database storage.

    Possession of raw OIDC values such as authorisation codes and access tokens
    is enough to use them. This helper stores a keyed HMAC-SHA256 digest instead
    of the raw value.

    :param value: The raw value to hash.
    :type value: str
    :returns: The hexadecimal HMAC digest for the value.
    :rtype: str
    """

    return hmac.new(
        key=settings.SECRET_KEY.encode("utf-8"),
        msg=value.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()


def verify_oidc_value(value: str, value_hash: str) -> bool:
    """
    Verify a submitted OIDC value against a stored hash.

    Constant-time comparison is used to avoid leaking information through timing
    differences.

    :param value: The submitted raw value.
    :type value: str
    :param value_hash: The stored value hash.
    :type value_hash: str
    :returns: ``True`` if the submitted value matches the stored hash.
    :rtype: bool
    """

    submitted_hash = hash_oidc_value(value=value)

    return hmac.compare_digest(submitted_hash, value_hash)


def generate_client_id() -> str:
    """
    Generate a public OIDC client identifier.

    :returns: A URL-safe OIDC client identifier.
    :rtype: str
    """

    return generate_urlsafe_value(byte_count=CLIENT_ID_BYTES)


def generate_client_secret() -> str:
    """
    Generate a high-entropy OIDC client secret.

    :returns: A URL-safe OIDC client secret.
    :rtype: str
    """

    return generate_urlsafe_value(byte_count=CLIENT_SECRET_BYTES)


def hash_client_secret(client_secret: str) -> str:
    """
    Hash an OIDC client secret for database storage.

    :param client_secret: The raw OIDC client secret.
    :type client_secret: str
    :returns: The hexadecimal HMAC digest for the client secret.
    :rtype: str
    """

    return hash_oidc_value(value=client_secret)


def verify_client_secret(client_secret: str, client_secret_hash: str) -> bool:
    """
    Verify a submitted OIDC client secret against a stored hash.

    :param client_secret: The submitted raw OIDC client secret.
    :type client_secret: str
    :param client_secret_hash: The stored OIDC client secret hash.
    :type client_secret_hash: str
    :returns: ``True`` if the submitted secret matches the stored hash.
    :rtype: bool
    """

    return verify_oidc_value(
        value=client_secret,
        value_hash=client_secret_hash,
    )


def generate_authorisation_state() -> str:
    """
    Generate an OIDC authorisation request state value.

    :returns: A URL-safe OIDC state value.
    :rtype: str
    """

    return generate_urlsafe_value(byte_count=AUTHORISATION_STATE_BYTES)


def generate_nonce() -> str:
    """
    Generate an OIDC nonce value.

    The nonce is included in the authorisation request and later returned inside
    the ID token. The client validates it to bind the ID token to the original
    authentication request.

    :returns: A URL-safe OIDC nonce value.
    :rtype: str
    """

    return generate_urlsafe_value(byte_count=NONCE_BYTES)


def generate_authorisation_code() -> str:
    """
    Generate a raw OIDC authorisation code.

    :returns: A URL-safe OIDC authorisation code.
    :rtype: str
    """

    return generate_urlsafe_value(byte_count=AUTHORISATION_CODE_BYTES)


def hash_authorisation_code(authorisation_code: str) -> str:
    """
    Hash an OIDC authorisation code for database storage.

    :param authorisation_code: The raw OIDC authorisation code.
    :type authorisation_code: str
    :returns: The hexadecimal HMAC digest for the authorisation code.
    :rtype: str
    """

    return hash_oidc_value(value=authorisation_code)


def generate_access_token() -> str:
    """
    Generate a raw OIDC access token.

    :returns: A URL-safe OIDC access token.
    :rtype: str
    """

    return generate_urlsafe_value(byte_count=ACCESS_TOKEN_BYTES)


def hash_access_token(access_token: str) -> str:
    """
    Hash an OIDC access token for database storage.

    :param access_token: The raw OIDC access token.
    :type access_token: str
    :returns: The hexadecimal HMAC digest for the access token.
    :rtype: str
    """

    return hash_oidc_value(value=access_token)
