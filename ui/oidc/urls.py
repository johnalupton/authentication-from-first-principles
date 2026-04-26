# oidc/urls.py

from django.urls import path
from oidc import views

app_name = "oidc"

urlpatterns = [
    path("login/", views.login_view, name="login"),
    path("login/start/", views.login_start_view, name="login_start"),
    path("callback/", views.callback_view, name="callback"),
    path(
        "callback/exchange/",
        views.callback_exchange_view,
        name="callback_exchange",
    ),
    path("me/", views.me_view, name="me"),
    path("server/authorize/", views.authorize_view, name="authorize"),
    path("server/token/", views.token_view, name="token"),
    path("server/userinfo/", views.userinfo_view, name="userinfo"),
]
