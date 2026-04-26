from cookie_auth.models import CookieUser
from django.db import models
from django.utils import timezone


class OIDCClient(models.Model):
    """
    Store a registered OpenID Connect client application.

    In OpenID Connect terminology, the client application is often called the
    relying party because it relies on the identity provider's assertion about
    the authenticated user.

    .. attribute:: name
       :type: models.CharField

       Human-readable name for the OIDC client application.

    .. attribute:: client_id
       :type: models.CharField

       Public identifier used by the client when starting an OIDC flow.

    .. attribute:: client_secret_hash
       :type: models.CharField

       Hashed client secret used by confidential clients at the token endpoint.

    .. attribute:: redirect_uri
       :type: models.URLField

       Exact callback URI that the identity provider may redirect back to.

    .. attribute:: is_active
       :type: models.BooleanField

       Whether this client is currently allowed to use the OIDC provider.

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
        verbose_name = "OIDC client"
        verbose_name_plural = "OIDC clients"
        db_table = "oidc_client"

    def __str__(self) -> str:
        """
        Return the human-readable client name.

        :returns: The registered OIDC client name.
        :rtype: str
        """

        return self.name


class OIDCAuthorisationCode(models.Model):
    """
    Store a short-lived OpenID Connect authorisation code.

    The raw authorisation code is returned to the OIDC client through the
    browser redirect. Only a hash of the code is stored server-side. The nonce
    is stored so it can later be included in the ID token issued at the token
    endpoint.

    .. attribute:: resource_owner
       :type: models.ForeignKey

       The human user who authenticated during the OIDC request.

    .. attribute:: client
       :type: models.ForeignKey

       The OIDC client application receiving the authorisation code.

    .. attribute:: code_hash
       :type: models.CharField

       Hashed authorisation code used for later verification.

    .. attribute:: redirect_uri
       :type: models.URLField

       Redirect URI bound to this authorisation code.

    .. attribute:: scope
       :type: models.CharField

       OIDC scope authorised for this code.

    .. attribute:: nonce
       :type: models.CharField

       OIDC nonce from the original authentication request.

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
        related_name="oidc_authorisation_codes",
    )
    client = models.ForeignKey(
        OIDCClient,
        on_delete=models.CASCADE,
        related_name="authorisation_codes",
    )
    code_hash = models.CharField(max_length=255, unique=True)
    redirect_uri = models.URLField(max_length=500)
    scope = models.CharField(max_length=255)
    nonce = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "OIDC authorisation code"
        verbose_name_plural = "OIDC authorisation codes"
        db_table = "oidc_authorisation_code"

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


class OIDCAccessToken(models.Model):
    """
    Store an issued OIDC access token.

    The raw access token is returned to the OIDC client after a successful token
    exchange. Only a hash of the token is stored provider-side.

    .. attribute:: resource_owner
       :type: models.ForeignKey

       The human user whose information may be accessed.

    .. attribute:: client
       :type: models.ForeignKey

       The OIDC client application that received the access token.

    .. attribute:: token_hash
       :type: models.CharField

       Hashed access token used for later verification.

    .. attribute:: scope
       :type: models.CharField

       Scope granted to this access token.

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
        related_name="oidc_access_tokens",
    )
    client = models.ForeignKey(
        OIDCClient,
        on_delete=models.CASCADE,
        related_name="access_tokens",
    )
    token_hash = models.CharField(max_length=255, unique=True)
    scope = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "OIDC access token"
        verbose_name_plural = "OIDC access tokens"
        db_table = "oidc_access_token"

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
        Revoke this OIDC access token.

        :returns: None.
        :rtype: None
        """

        self.revoked_at = timezone.now()
        self.save(update_fields=["revoked_at"])


class OIDCClientToken(models.Model):
    """
    Store tokens received by the demo OIDC client.

    This model belongs to the client side of the demo. It stores the raw access
    token and raw ID token returned by the token endpoint.

    .. attribute:: resource_owner
       :type: models.ForeignKey

       The local cookie-auth user associated with this received token set.

    .. attribute:: client
       :type: models.ForeignKey

       The OIDC client application that received the tokens.

    .. attribute:: access_token
       :type: models.CharField

       The raw OIDC access token returned by the token endpoint.

    .. attribute:: id_token
       :type: models.TextField

       The raw OIDC ID token returned by the token endpoint.

    .. attribute:: token_type
       :type: models.CharField

       The token type returned by the token endpoint.

    .. attribute:: scope
       :type: models.CharField

       Scope attached to the received token set.

    .. attribute:: created_at
       :type: models.DateTimeField

       Timestamp recording when the client stored the token set.

    .. attribute:: expires_at
       :type: models.DateTimeField

       Timestamp after which the stored token set should no longer be used.

    .. attribute:: revoked_at
       :type: models.DateTimeField

       Timestamp recording when the stored token set was locally revoked, if
       applicable.
    """

    resource_owner = models.ForeignKey(
        CookieUser,
        on_delete=models.CASCADE,
        related_name="oidc_client_tokens",
    )
    client = models.ForeignKey(
        OIDCClient,
        on_delete=models.CASCADE,
        related_name="client_tokens",
    )
    access_token = models.CharField(max_length=500)
    id_token = models.TextField()
    token_type = models.CharField(max_length=50, default="Bearer")
    scope = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "OIDC client token"
        verbose_name_plural = "OIDC client tokens"
        db_table = "oidc_client_token"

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
        Return whether this stored token set has expired.

        :returns: ``True`` if the stored token set has expired.
        :rtype: bool
        """

        return timezone.now() >= self.expires_at

    @property
    def is_revoked(self) -> bool:
        """
        Return whether this stored token set has been locally revoked.

        :returns: ``True`` if the stored token set has been revoked.
        :rtype: bool
        """

        return self.revoked_at is not None

    @property
    def is_active(self) -> bool:
        """
        Return whether this stored token set is currently usable.

        :returns: ``True`` if the stored token set is unexpired and unrevoked.
        :rtype: bool
        """

        return not self.is_expired and not self.is_revoked

    def revoke(self) -> None:
        """
        Revoke this stored token set locally.

        :returns: None.
        :rtype: None
        """

        self.revoked_at = timezone.now()
        self.save(update_fields=["revoked_at"])
