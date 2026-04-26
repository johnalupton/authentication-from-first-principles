# oauth2/models.py

from cookie_auth.models import CookieUser
from django.db import models
from django.db.models import Q
from django.utils import timezone


class OAuth2Client(models.Model):
    """
    Store a registered OAuth2 client application.

    An OAuth2 client is the application requesting delegated access. It is
    distinct from the resource owner, which is the human user.

    .. attribute:: name
       :type: models.CharField

       Human-readable name for the client application.

    .. attribute:: client_id
       :type: models.CharField

       Public identifier used by the client when starting an OAuth2 flow.

    .. attribute:: client_secret_hash
       :type: models.CharField

       Hashed client secret used by confidential clients at the token endpoint.

    .. attribute:: redirect_uri
       :type: models.URLField

       Exact callback URI that the authorisation server may redirect back to.

    .. attribute:: is_active
       :type: models.BooleanField

       Whether this client is currently allowed to use the OAuth2 server.

    .. attribute:: created_at
       :type: models.DateTimeField

       Timestamp recording when the client was registered.
    """

    name = models.CharField(max_length=255)
    client_id = models.CharField(max_length=128, unique=True)
    client_secret_hash = models.CharField(max_length=255)
    redirect_uri = models.URLField(max_length=500)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "OAuth2 client"
        verbose_name_plural = "OAuth2 clients"
        db_table = "oauth2_client"

    def __str__(self) -> str:
        """
        Return the human-readable client name.

        :returns: The registered client name.
        :rtype: str
        """

        return self.name


class OAuth2Consent(models.Model):
    """
    Store a resource owner's consent for an OAuth2 client and scope.

    This model answers the question: has this human user allowed this client
    application to request this scope?

    .. attribute:: resource_owner
       :type: models.ForeignKey

       The human user who granted consent.

    .. attribute:: client
       :type: models.ForeignKey

       The OAuth2 client application that received consent.

    .. attribute:: scope
       :type: models.CharField

       The OAuth2 scope granted by the resource owner.

    .. attribute:: granted_at
       :type: models.DateTimeField

       Timestamp recording when consent was granted.

    .. attribute:: revoked_at
       :type: models.DateTimeField

       Timestamp recording when consent was revoked, if applicable.
    """

    resource_owner = models.ForeignKey(
        CookieUser,
        on_delete=models.CASCADE,
        related_name="oauth2_consents",
    )
    client = models.ForeignKey(
        OAuth2Client,
        on_delete=models.CASCADE,
        related_name="consents",
    )
    scope = models.CharField(max_length=255)
    granted_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "OAuth2 consent"
        verbose_name_plural = "OAuth2 consents"
        db_table = "oauth2_consent"
        constraints = [
            models.UniqueConstraint(
                fields=["resource_owner", "client", "scope"],
                condition=Q(revoked_at__isnull=True),
                name="unique_active_oauth2_consent",
            ),
        ]

    def __str__(self) -> str:
        """
        Return a human-readable consent description.

        :returns: A readable description of the resource owner, client, and scope.
        :rtype: str
        """

        return f"{self.resource_owner.email} -> {self.client.name}: {self.scope}"

    @property
    def is_active(self) -> bool:
        """
        Return whether this consent is currently active.

        :returns: ``True`` if the consent has not been revoked.
        :rtype: bool
        """

        return self.revoked_at is None

    def revoke(self) -> None:
        """
        Revoke this OAuth2 consent.

        :returns: None.
        :rtype: None
        """

        self.revoked_at = timezone.now()
        self.save(update_fields=["revoked_at"])


class OAuth2AuthorisationCode(models.Model):
    """
    Store a short-lived OAuth2 authorisation code.

    The raw authorisation code is returned to the client through the browser
    redirect. Only a hash of the code is stored server-side.

    .. attribute:: resource_owner
       :type: models.ForeignKey

       The human user who authorised the OAuth2 request.

    .. attribute:: client
       :type: models.ForeignKey

       The OAuth2 client application receiving the authorisation code.

    .. attribute:: code_hash
       :type: models.CharField

       Hashed authorisation code used for later verification.

    .. attribute:: redirect_uri
       :type: models.URLField

       Redirect URI bound to this authorisation code.

    .. attribute:: scope
       :type: models.CharField

       OAuth2 scope authorised for this code.

    .. attribute:: created_at
       :type: models.DateTimeField

       Timestamp recording when the code was created.

    .. attribute:: expires_at
       :type: models.DateTimeField

       Timestamp after which the code is no longer valid.

    .. attribute:: used_at
       :type: models.DateTimeField

       Timestamp recording when the code was consumed, if applicable.
    """

    resource_owner = models.ForeignKey(
        CookieUser,
        on_delete=models.CASCADE,
        related_name="oauth2_authorisation_codes",
    )
    client = models.ForeignKey(
        OAuth2Client,
        on_delete=models.CASCADE,
        related_name="authorisation_codes",
    )
    code_hash = models.CharField(max_length=255, unique=True)
    redirect_uri = models.URLField(max_length=500)
    scope = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "OAuth2 authorisation code"
        verbose_name_plural = "OAuth2 authorisation codes"
        db_table = "oauth2_authorisation_code"

    def __str__(self) -> str:
        """
        Return a human-readable authorisation code description.

        :returns: A readable description of the client and scope.
        :rtype: str
        """

        return f"{self.client.name}: {self.scope}"

    @property
    def is_expired(self) -> bool:
        """
        Return whether this authorisation code has expired.

        :returns: ``True`` if the code has expired.
        :rtype: bool
        """

        return timezone.now() >= self.expires_at

    @property
    def is_used(self) -> bool:
        """
        Return whether this authorisation code has already been used.

        :returns: ``True`` if the code has already been consumed.
        :rtype: bool
        """

        return self.used_at is not None

    @property
    def is_usable(self) -> bool:
        """
        Return whether this authorisation code can still be exchanged.

        :returns: ``True`` if the code is unused and unexpired.
        :rtype: bool
        """

        return not self.is_used and not self.is_expired

    def mark_used(self) -> None:
        """
        Mark this authorisation code as consumed.

        :returns: None.
        :rtype: None
        """

        self.used_at = timezone.now()
        self.save(update_fields=["used_at"])


class OAuth2AccessToken(models.Model):
    """
    Store an issued OAuth2 access token.

    The raw access token is returned to the OAuth2 client after a successful
    token exchange. Only a hash of the token is stored server-side.

    .. attribute:: resource_owner
       :type: models.ForeignKey

       The human user whose protected resource may be accessed.

    .. attribute:: client
       :type: models.ForeignKey

       The OAuth2 client application that received the access token.

    .. attribute:: token_hash
       :type: models.CharField

       Hashed access token used for later verification.

    .. attribute:: scope
       :type: models.CharField

       OAuth2 scope granted to this access token.

    .. attribute:: created_at
       :type: models.DateTimeField

       Timestamp recording when the access token was issued.

    .. attribute:: expires_at
       :type: models.DateTimeField

       Timestamp after which the access token is no longer valid.

    .. attribute:: revoked_at
       :type: models.DateTimeField

       Timestamp recording when the access token was revoked, if applicable.
    """

    resource_owner = models.ForeignKey(
        CookieUser,
        on_delete=models.CASCADE,
        related_name="oauth2_access_tokens",
    )
    client = models.ForeignKey(
        OAuth2Client,
        on_delete=models.CASCADE,
        related_name="access_tokens",
    )
    token_hash = models.CharField(max_length=255, unique=True)
    scope = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "OAuth2 access token"
        verbose_name_plural = "OAuth2 access tokens"
        db_table = "oauth2_access_token"

    def __str__(self) -> str:
        """
        Return a human-readable access token description.

        :returns: A readable description of the client and scope.
        :rtype: str
        """

        return f"{self.client.name}: {self.scope}"

    @property
    def is_expired(self) -> bool:
        """
        Return whether this access token has expired.

        :returns: ``True`` if the access token has expired.
        :rtype: bool
        """

        return timezone.now() >= self.expires_at

    @property
    def is_revoked(self) -> bool:
        """
        Return whether this access token has been revoked.

        :returns: ``True`` if the access token has been revoked.
        :rtype: bool
        """

        return self.revoked_at is not None

    @property
    def is_active(self) -> bool:
        """
        Return whether this access token is currently active.

        :returns: ``True`` if the access token is unexpired and unrevoked.
        :rtype: bool
        """

        return not self.is_expired and not self.is_revoked

    def revoke(self) -> None:
        """
        Revoke this OAuth2 access token.

        :returns: None.
        :rtype: None
        """

        self.revoked_at = timezone.now()
        self.save(update_fields=["revoked_at"])


class OAuth2ClientToken(models.Model):
    """
    Store an access token received by the demo OAuth2 client.

    This model belongs to the client side of the demo. It stores the raw access
    token returned by the token endpoint so the client can later call protected
    resource endpoints.

    .. attribute:: resource_owner
       :type: models.ForeignKey

       The local cookie-auth user associated with this received token.

    .. attribute:: client
       :type: models.ForeignKey

       The OAuth2 client application that received the token.

    .. attribute:: access_token
       :type: models.CharField

       The raw OAuth2 access token returned by the token endpoint.

    .. attribute:: token_type
       :type: models.CharField

       The OAuth2 token type returned by the token endpoint.

    .. attribute:: scope
       :type: models.CharField

       OAuth2 scope attached to the received token.

    .. attribute:: created_at
       :type: models.DateTimeField

       Timestamp recording when the client stored the token.

    .. attribute:: expires_at
       :type: models.DateTimeField

       Timestamp after which the stored token should no longer be used.

    .. attribute:: revoked_at
       :type: models.DateTimeField

       Timestamp recording when the stored token was locally revoked, if
       applicable.
    """

    resource_owner = models.ForeignKey(
        CookieUser,
        on_delete=models.CASCADE,
        related_name="oauth2_client_tokens",
    )
    client = models.ForeignKey(
        OAuth2Client,
        on_delete=models.CASCADE,
        related_name="client_tokens",
    )
    access_token = models.CharField(max_length=500)
    token_type = models.CharField(max_length=50, default="Bearer")
    scope = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "OAuth2 client token"
        verbose_name_plural = "OAuth2 client tokens"
        db_table = "oauth2_client_token"

    def __str__(self) -> str:
        """
        Return a human-readable client token description.

        :returns: A readable description of the resource owner, client, and
            scope.
        :rtype: str
        """

        return f"{self.resource_owner.email} -> {self.client.name}: {self.scope}"

    @property
    def is_expired(self) -> bool:
        """
        Return whether this stored client token has expired.

        :returns: ``True`` if the stored client token has expired.
        :rtype: bool
        """

        return timezone.now() >= self.expires_at

    @property
    def is_revoked(self) -> bool:
        """
        Return whether this stored client token has been locally revoked.

        :returns: ``True`` if the stored client token has been revoked.
        :rtype: bool
        """

        return self.revoked_at is not None

    @property
    def is_active(self) -> bool:
        """
        Return whether this stored client token is currently usable.

        :returns: ``True`` if the stored client token is unexpired and
            unrevoked.
        :rtype: bool
        """

        return not self.is_expired and not self.is_revoked

    def revoke(self) -> None:
        """
        Revoke this stored client token locally.

        :returns: None.
        :rtype: None
        """

        self.revoked_at = timezone.now()
        self.save(update_fields=["revoked_at"])
