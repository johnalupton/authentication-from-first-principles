from collections.abc import Callable

from cookie_auth.helpers import hash_session_key
from cookie_auth.models import CookieSession
from django.conf import settings
from django.http import HttpRequest, HttpResponse


class CookieSessionMiddleware:
    """
    Attach cookie-authentication state to each request.

    This middleware reads the raw session identifier from the browser cookie,
    hashes it, looks up the matching server-side session, and attaches the
    authenticated user to the request.

    .. attribute:: get_response

       The next callable in Django's middleware chain.

       :type: Callable[[HttpRequest], HttpResponse]
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """
        Initialise the middleware.

        :param get_response: The next callable in Django's middleware chain.
        :type get_response: Callable[[HttpRequest], HttpResponse]
        """
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """
        Attach ``cookie_user`` and ``cookie_session`` attributes to the request.

        :param request: The incoming HTTP request.
        :type request: HttpRequest
        :returns: The HTTP response returned by the rest of the middleware chain.
        :rtype: HttpResponse
        """
        setattr(request, "cookie_user", None)  # noqa: B010
        setattr(request, "cookie_session", None)  # noqa: B010

        raw_session_key = request.COOKIES.get(settings.COOKIE_AUTH_SESSION_COOKIE_NAME)

        if raw_session_key:
            session_key_hash = hash_session_key(raw_session_key)
            cookie_session = (
                CookieSession.objects.select_related("user").filter(session_key_hash=session_key_hash).first()
            )

            if cookie_session is not None and cookie_session.is_valid and cookie_session.user.is_active:
                setattr(request, "cookie_user", cookie_session.user)  # noqa: B010
                setattr(request, "cookie_session", cookie_session)  # noqa: B010

        return self.get_response(request)
