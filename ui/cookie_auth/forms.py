from django.forms import CharField, EmailField, Form, PasswordInput


class CookieLoginForm(Form):
    """
    Validate login form input for cookie-based authentication.

    .. attribute:: email

       The submitted email address.

       :type: EmailField

    .. attribute:: password

       The submitted password.

       :type: CharField
    """

    email = EmailField()
    password = CharField(widget=PasswordInput)
