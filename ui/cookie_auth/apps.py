from django.apps import AppConfig


class CookieAuthConfig(AppConfig):
    """
    Configure the cookie-based authorisation app.

    .. attribute:: default_auto_field

       The default primary key field type for models in this app.

       :type: str

    .. attribute:: name

       The full Python import path for the app.

       :type: str

    .. attribute:: label

       The short Django app label. This must be a valid Python identifier.

       :type: str

    .. attribute:: verbose_name

       The human-readable app name.

       :type: str
    """

    default_auto_field = "django.db.models.BigAutoField"
    name = "cookie_auth"
    label = "cookie_auth"
    verbose_name = "Cookie Authorisation"
