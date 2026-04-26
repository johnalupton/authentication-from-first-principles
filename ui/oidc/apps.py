# oidc/apps.py

from django.apps import AppConfig


class OidcConfig(AppConfig):
    """
    Configure the OpenID Connect demonstration application.

    .. attribute:: default_auto_field
       :type: str

       The default primary key field type for models in this app.

    .. attribute:: name
       :type: str

       The full Python import path for the app.

    .. attribute:: label
       :type: str

       The valid Python identifier used as the Django app label.

    .. attribute:: verbose_name
       :type: str

       The human-readable app name used by Django.
    """

    default_auto_field = "django.db.models.BigAutoField"
    name = "oidc"
    label = "oidc"
    verbose_name = "OpenID Connect"
