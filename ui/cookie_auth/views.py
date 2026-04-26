from datetime import timedelta

from cookie_auth.forms import CookieLoginForm
from cookie_auth.helpers import generate_session_key, hash_session_key, verify_password
from cookie_auth.models import CookieSession, CookieUser
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone


def login_view(request: HttpRequest) -> HttpResponse:
    """
    Authenticate a cookie user and issue a secure session cookie.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: The login page response or a redirect to the requested next page.
    :rtype: HttpResponse
    """

    default_next_url = reverse("cookie_auth:me")
    next_url = request.POST.get("next") or request.GET.get("next") or default_next_url

    if request.method == "POST":
        form = CookieLoginForm(request.POST)

        if form.is_valid():
            email = form.cleaned_data["email"].lower()
            password = form.cleaned_data["password"]

            cookie_user = CookieUser.objects.filter(
                email=email,
                is_active=True,
            ).first()

            if cookie_user is not None and verify_password(
                password,
                cookie_user.password_hash,
            ):
                raw_session_key = generate_session_key()
                session_key_hash = hash_session_key(raw_session_key)
                expires_at = timezone.now() + timedelta(
                    seconds=settings.COOKIE_AUTH_SESSION_MAX_AGE_SECONDS,
                )

                CookieSession.objects.create(
                    user=cookie_user,
                    session_key_hash=session_key_hash,
                    expires_at=expires_at,
                )

                response = redirect(next_url)
                response.set_cookie(
                    key=settings.COOKIE_AUTH_SESSION_COOKIE_NAME,
                    value=raw_session_key,
                    expires=expires_at,
                    httponly=settings.COOKIE_AUTH_SESSION_COOKIE_HTTPONLY,
                    secure=settings.COOKIE_AUTH_SESSION_COOKIE_SECURE,
                    samesite=settings.COOKIE_AUTH_SESSION_COOKIE_SAMESITE,  # type: ignore[arg-type]
                    path="/",
                )
                return response

            form.add_error(None, "Invalid email or password.")
    else:
        form = CookieLoginForm()

    return render(
        request,
        "cookie_auth/login.html",
        {
            "form": form,
            "next_url": next_url,
        },
    )


def logout_view(request: HttpRequest) -> HttpResponse:
    """
    Revoke the active cookie session and clear the browser cookie.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A redirect to the login page.
    :rtype: HttpResponse
    """
    cookie_session = getattr(request, "cookie_session", None)

    if cookie_session is not None:
        cookie_session.revoked_at = timezone.now()
        cookie_session.save(update_fields=["revoked_at"])

    response = redirect("cookie_auth:login")
    response.delete_cookie(
        key=settings.COOKIE_AUTH_SESSION_COOKIE_NAME,
        samesite=settings.COOKIE_AUTH_SESSION_COOKIE_SAMESITE,  # type: ignore
        path="/",
    )
    return response


def me_view(request: HttpRequest) -> HttpResponse:
    """
    Render the current authenticated cookie user.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: The current-user page, or a redirect to the login page.
    :rtype: HttpResponse
    """
    cookie_user = getattr(request, "cookie_user", None)

    if cookie_user is None:
        return redirect("cookie_auth:login")

    return render(request, "cookie_auth/me.html", {"cookie_user": cookie_user})
