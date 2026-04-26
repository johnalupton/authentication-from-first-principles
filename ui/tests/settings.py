import os
import secrets

os.environ["SECRET_KEY"] = secrets.token_hex(20)
os.environ["DJANGO_ALLOWED_HOSTS"] = ""
os.environ["SQL_ENGINE"] = ""
os.environ["POSTGRES_DB"] = ""
os.environ["POSTGRES_USER"] = ""
os.environ["POSTGRES_PASSWORD"] = ""
os.environ["POSTGRES_HOST"] = ""
os.environ["POSTGRES_PORT"] = ""
os.environ["OAUTH2_DEMO_CLIENT_ID"] = ""
os.environ["OAUTH2_DEMO_REDIRECT_URI"] = ""
os.environ["OAUTH2_DEMO_SCOPE"] = ""
os.environ["OAUTH2_DEMO_CLIENT_SECRET"] = ""
os.environ["OIDC_DEMO_CLIENT_ID"] = ""
os.environ["OIDC_DEMO_CLIENT_SECRET"] = ""
os.environ["OIDC_DEMO_REDIRECT_URI"] = ""
os.environ["OIDC_DEMO_SCOPE"] = ""


from affp.settings import *  # noqa

STORAGES = {
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
    },
}


# overwriting the default database settings to use sqlite in-memory for testing
DATABASES = {  # type: ignore
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}
