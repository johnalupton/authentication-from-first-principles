from django.db import models
from django.utils import timezone


class CookieUser(models.Model):
    """
    Represent a user for the cookie-based authentication implementation.

    This model does not use ``django.contrib.auth``. It stores only the data
    needed for the first-principles cookie authentication flow.

    .. attribute:: email

       The user's unique email address.

       :type: str

    .. attribute:: password_hash

       The encoded password hash.

       :type: str

    .. attribute:: display_name

       A human-readable display name.

       :type: str

    .. attribute:: is_active

       Whether this user may authenticate.

       :type: bool

    .. attribute:: created_at

       The timestamp when the user was created.

       :type: datetime.datetime
    """

    email = models.EmailField(unique=True)
    password_hash = models.TextField()
    display_name = models.CharField(max_length=150)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        verbose_name = "cookie user"
        verbose_name_plural = "cookie users"
        db_table = "cookie_user"
        ordering = ["email"]

    def __str__(self) -> str:
        """
        Return a readable representation of the user.

        :returns: The user's email address.
        :rtype: str
        """
        return self.email


class CookieSession(models.Model):
    """
    Represent a server-side cookie login session.

    The raw session identifier is never stored in the database. The browser gets
    the raw session identifier in a cookie, while the database stores only a
    keyed hash of that identifier.

    .. attribute:: user

       The user authenticated by this session.

       :type: cookie_auth.models.CookieUser

    .. attribute:: session_key_hash

       A keyed hash of the raw session identifier.

       :type: str

    .. attribute:: created_at

       The timestamp when the session was created.

       :type: datetime.datetime

    .. attribute:: expires_at

       The timestamp after which the session is no longer valid.

       :type: datetime.datetime

    .. attribute:: revoked_at

       The timestamp when the session was manually revoked, if any.

       :type: datetime.datetime | None
    """

    user = models.ForeignKey(CookieUser, on_delete=models.CASCADE, related_name="sessions")
    session_key_hash = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "cookie session"
        verbose_name_plural = "cookie sessions"
        db_table = "cookie_session"
        indexes = [
            models.Index(fields=["session_key_hash"]),
            models.Index(fields=["expires_at"]),
        ]

    def __str__(self) -> str:
        """
        Return a readable representation of the session.

        :returns: A string containing the session owner and expiry timestamp.
        :rtype: str
        """
        return f"{self.user.email} until {self.expires_at.isoformat()}"

    @property
    def is_valid(self) -> bool:
        """
        Return whether the session is currently valid.

        :returns: ``True`` when the session has not expired or been revoked.
        :rtype: bool
        """
        return self.revoked_at is None and self.expires_at > timezone.now()
