"""
URL configuration for affp project.
"""

from affp.views import health
from django.urls import include, path

urlpatterns = [
    path("health/", health),
    path("cookie-auth/", include("cookie_auth.urls")),
    path("oauth2/", include("oauth2.urls")),
    path("oidc/", include("oidc.urls")),
]
