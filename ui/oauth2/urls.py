# oauth2/urls.py

from django.urls import path
from oauth2 import views

app_name = "oauth2"

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("callback/", views.callback_view, name="callback"),
    path("me/", views.me_view, name="me"),
    path("server/authorize/", views.authorize_view, name="authorize"),
    path("server/token/", views.token_view, name="token"),
    path("server/resource/me/", views.resource_me_view, name="resource_me"),
    path("grant/", views.grant_view, name="grant"),
    path(
        "callback/exchange/",
        views.callback_exchange_view,
        name="callback_exchange",
    ),
    path("login/start/", views.login_start_view, name="login_start"),
]
