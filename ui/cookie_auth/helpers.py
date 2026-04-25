import base64
import hashlib
import hmac
import secrets

from django.conf import settings

PASSWORD_ITERATIONS = 390_000  # pragma: allowlist secret


def hash_password(password: str) -> str:
    """
    Hash a plain-text password.

    :param password: The plain-text password to hash.
    :type password: str
    :returns: The encoded password hash.
    :rtype: str
    """
    salt = secrets.token_urlsafe(16)
    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PASSWORD_ITERATIONS,
    )
    encoded_key = base64.b64encode(derived_key).decode("ascii")
    return f"{salt}${encoded_key}"


def verify_password(password: str, encoded_password: str) -> bool:
    """
    Verify a plain-text password against an encoded password hash.

    :param password: The plain-text password candidate.
    :type password: str
    :param encoded_password: The encoded password hash.
    :type encoded_password: str
    :returns: ``True`` if the password matches, otherwise ``False``.
    :rtype: bool
    """
    try:
        salt, expected_key = encoded_password.split("$", 3)
    except ValueError:
        return False

    derived_key = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PASSWORD_ITERATIONS,
    )
    actual_key = base64.b64encode(derived_key).decode("ascii")

    return hmac.compare_digest(actual_key, expected_key)


def generate_session_key() -> str:
    """
    Generate a high-entropy session identifier.

    :returns: A URL-safe random session identifier.
    :rtype: str
    """
    return secrets.token_urlsafe(32)


def hash_session_key(session_key: str) -> str:
    """
    Hash a raw session identifier for database storage.

    :param session_key: The raw session identifier.
    :type session_key: str
    :returns: A hexadecimal HMAC-SHA256 digest.
    :rtype: str
    """
    secret = settings.SECRET_KEY.encode("utf-8")
    message = session_key.encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()
