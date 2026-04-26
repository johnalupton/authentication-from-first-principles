import hmac
import json
from datetime import timedelta
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from cookie_auth.models import CookieUser
from django.conf import settings
from django.db import transaction
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
    HttpResponseNotAllowed,
    HttpResponseRedirect,
    JsonResponse,
)
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from oauth2.crypto import (
    generate_access_token,
    generate_authorisation_code,
    generate_authorisation_state,
    hash_access_token,
    hash_authorisation_code,
    verify_client_secret,
)
from oauth2.models import OAuth2AccessToken, OAuth2AuthorisationCode, OAuth2Client, OAuth2ClientToken, OAuth2Consent


def get_resource_owner(request: HttpRequest) -> CookieUser | None:
    """
    Return the authenticated resource owner for the OAuth2 demo.

    This demo uses the completed cookie-auth module as the way the
    authorisation server identifies the human user.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: The authenticated cookie user, or ``None``.
    :rtype: CookieUser | None
    """

    cookie_user = getattr(request, "cookie_user", None)

    if isinstance(cookie_user, CookieUser):
        return cookie_user

    return None


def grant_view(request: HttpRequest) -> HttpResponse:
    """
    Create a resource-owner grant for an OAuth2 client and scope.

    The resource owner must already be logged in through the cookie-auth module.
    This view deliberately creates consent before the OAuth2 authorisation
    endpoint is called.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered grant page, redirect, or error response.
    :rtype: HttpResponse
    """

    resource_owner = get_resource_owner(request=request)

    if resource_owner is None:
        login_path = reverse("cookie_auth:login")
        query_string = urlencode({"next": request.get_full_path()})

        return redirect(f"{login_path}?{query_string}")

    client_id = request.POST.get("client_id") or request.GET.get("client_id")
    scope = request.POST.get("scope") or request.GET.get("scope")

    if not client_id:
        return HttpResponseBadRequest("Missing client_id.")

    if not scope:
        return HttpResponseBadRequest("Missing scope.")

    try:
        client = OAuth2Client.objects.get(
            client_id=client_id,
            is_active=True,
        )
    except OAuth2Client.DoesNotExist:
        return HttpResponseBadRequest("Unknown or inactive client_id.")

    requested_scopes = set(scope.split())
    supported_scopes = set(settings.OAUTH2_SERVER_SUPPORTED_SCOPES)
    unsupported_scopes = requested_scopes - supported_scopes

    if unsupported_scopes:
        return HttpResponseBadRequest("Unsupported scope.")

    existing_consent = OAuth2Consent.objects.filter(
        resource_owner=resource_owner,
        client=client,
        scope=scope,
        revoked_at__isnull=True,
    ).first()

    if request.method == "POST":
        if existing_consent is None:
            OAuth2Consent.objects.create(
                resource_owner=resource_owner,
                client=client,
                scope=scope,
            )

        return redirect("oauth2:login")

    if request.method != "GET":
        return HttpResponseForbidden("Unsupported method.")

    return render(
        request=request,
        template_name="oauth2/grant.html",
        context={
            "client": client,
            "scope": scope,
            "resource_owner": resource_owner,
            "existing_consent": existing_consent,
        },
    )


def login_view(request: HttpRequest) -> HttpResponseRedirect:
    """
    Start the OAuth2 demo by forcing cookie-auth resource-owner login.

    This view is the OAuth2 client entry point. For demo clarity, it always
    sends the browser to the cookie-auth login page before continuing to the
    OAuth2 authorisation request step.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A redirect response to the cookie-auth login page.
    :rtype: HttpResponseRedirect
    """

    next_path = reverse("oauth2:login_start")
    login_path = reverse("cookie_auth:login")
    query_string = urlencode({"next": next_path})

    return redirect(f"{login_path}?{query_string}")


def login_start_view(request: HttpRequest) -> HttpResponse:
    """
    Render the OAuth2 authorisation request step.

    This view runs after the resource owner has authenticated through the
    cookie-auth module. It generates state, stores it in a short-lived cookie,
    and displays the outgoing OAuth2 authorisation request.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered OAuth2 authorisation request step page.
    :rtype: HttpResponse
    """

    resource_owner = get_resource_owner(request=request)

    if resource_owner is None:
        return redirect("oauth2:login")

    state = generate_authorisation_state()

    context = {
        "response_type": "code",
        "client_id": settings.OAUTH2_DEMO_CLIENT_ID,
        "redirect_uri": settings.OAUTH2_DEMO_REDIRECT_URI,
        "scope": settings.OAUTH2_DEMO_SCOPE,
        "state": state,
    }

    response = render(
        request=request,
        template_name="oauth2/login.html",
        context=context,
    )

    response.set_cookie(
        key=settings.OAUTH2_STATE_COOKIE_NAME,
        value=state,
        max_age=settings.OAUTH2_STATE_COOKIE_MAX_AGE_SECONDS,
        secure=settings.OAUTH2_STATE_COOKIE_SECURE,
        httponly=True,
        samesite="Lax",
        path="/",
    )

    return response


def callback_exchange_view(request: HttpRequest) -> HttpResponse:
    """
    Exchange an OAuth2 authorisation code and store the received access token.

    This view belongs to the demo OAuth2 client side. It receives the
    authorisation code from the callback page, calls the token endpoint through
    a server-side back-channel request, and stores the returned raw access token
    for later protected resource calls.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A response confirming whether the token exchange succeeded.
    :rtype: HttpResponse
    """

    if request.method != "POST":
        return HttpResponseNotAllowed(["POST"])

    resource_owner = get_resource_owner(request=request)

    if resource_owner is None:
        return HttpResponse(
            "Resource owner is not authenticated.",
            status=401,
        )

    authorisation_code = request.POST.get("code")

    if not authorisation_code:
        return HttpResponseBadRequest("Missing authorisation code.")

    try:
        client = OAuth2Client.objects.get(
            client_id=settings.OAUTH2_DEMO_CLIENT_ID,
            is_active=True,
        )
    except OAuth2Client.DoesNotExist:
        return HttpResponseBadRequest("Configured OAuth2 client is invalid.")

    token_url = request.build_absolute_uri(reverse("oauth2:token"))

    request_body = urlencode(
        {
            "grant_type": "authorization_code",
            "code": authorisation_code,
            "redirect_uri": settings.OAUTH2_DEMO_REDIRECT_URI,
            "client_id": settings.OAUTH2_DEMO_CLIENT_ID,
            "client_secret": settings.OAUTH2_DEMO_CLIENT_SECRET,
        }
    ).encode("utf-8")

    token_request = Request(
        url=token_url,
        data=request_body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )

    try:
        with urlopen(token_request, timeout=10) as token_response:
            response_body = token_response.read().decode("utf-8")
    except HTTPError as exc:
        error_body = exc.read().decode("utf-8")

        return HttpResponse(
            f"Token endpoint returned an error: {error_body}",
            status=exc.code,
        )
    except URLError:
        return HttpResponse(
            "Could not reach OAuth2 token endpoint.",
            status=502,
        )

    token_payload = json.loads(response_body)

    access_token = token_payload.get("access_token")
    token_type = token_payload.get("token_type")
    expires_in = token_payload.get("expires_in")
    scope = token_payload.get("scope")

    if not isinstance(access_token, str):
        return HttpResponseBadRequest("Token response missing access_token.")

    if not isinstance(token_type, str):
        return HttpResponseBadRequest("Token response missing token_type.")

    if not isinstance(expires_in, int):
        return HttpResponseBadRequest("Token response missing expires_in.")

    if not isinstance(scope, str):
        return HttpResponseBadRequest("Token response missing scope.")

    expires_at = timezone.now() + timedelta(seconds=expires_in)

    OAuth2ClientToken.objects.create(
        resource_owner=resource_owner,
        client=client,
        access_token=access_token,
        token_type=token_type,
        scope=scope,
        expires_at=expires_at,
    )

    masked_access_token = f"{access_token[:8]}...{access_token[-8:]}"

    return render(
        request=request,
        template_name="oauth2/callback_exchange.html",
        context={
            "resource_owner": resource_owner,
            "client": client,
            "token_type": token_type,
            "scope": scope,
            "expires_in": expires_in,
            "masked_access_token": masked_access_token,
        },
    )


def callback_view(request: HttpRequest) -> HttpResponse:
    """
    Handle the demo OAuth2 client callback.

    The callback receives the authorisation code and state from the
    authorisation server. Before the code can be exchanged, the client validates
    that the returned state matches the state value stored when the OAuth2 flow
    was started.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered callback page or a bad request response.
    :rtype: HttpResponse
    """

    authorisation_code = request.GET.get("code")
    returned_state = request.GET.get("state")
    stored_state = request.COOKIES.get(settings.OAUTH2_STATE_COOKIE_NAME)

    if not authorisation_code:
        return HttpResponseBadRequest("Missing authorisation code.")

    if not returned_state:
        return HttpResponseBadRequest("Missing state.")

    if not stored_state:
        return HttpResponseBadRequest("Missing stored OAuth2 state.")

    if not hmac.compare_digest(returned_state, stored_state):
        invalid_response = HttpResponseBadRequest("Invalid OAuth2 state.")
        invalid_response.delete_cookie(
            settings.OAUTH2_STATE_COOKIE_NAME,
            path="/",
        )
        return invalid_response

    response = render(
        request=request,
        template_name="oauth2/callback.html",
        context={
            "authorisation_code": authorisation_code,
            "returned_state": returned_state,
            "stored_state": stored_state,
        },
    )
    response.delete_cookie(
        settings.OAUTH2_STATE_COOKIE_NAME,
        path="/",
    )

    return response


def authorize_view(request: HttpRequest) -> HttpResponse:  # noqa: C901
    """
    Validate an OAuth2 authorisation request and optionally issue a code.

    On ``GET``, this view validates the incoming authorisation request and
    renders a step-through page showing the result.

    On ``POST``, this view repeats the validation, issues a short-lived
    authorisation code, stores only its hash, and redirects the browser back to
    the registered client callback URI.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered validation page, redirect response, or error response.
    :rtype: HttpResponse
    """

    if request.method not in {"GET", "POST"}:
        return HttpResponseForbidden("Unsupported method.")

    request_data = request.POST if request.method == "POST" else request.GET

    response_type = request_data.get("response_type")
    client_id = request_data.get("client_id")
    redirect_uri = request_data.get("redirect_uri")
    scope = request_data.get("scope")
    state = request_data.get("state")

    if response_type != "code":
        return HttpResponseBadRequest("Unsupported response_type.")

    if not client_id:
        return HttpResponseBadRequest("Missing client_id.")

    try:
        client = OAuth2Client.objects.get(
            client_id=client_id,
            is_active=True,
        )
    except OAuth2Client.DoesNotExist:
        return HttpResponseBadRequest("Unknown or inactive client_id.")

    if not redirect_uri:
        return HttpResponseBadRequest("Missing redirect_uri.")

    if redirect_uri != client.redirect_uri:
        return HttpResponseBadRequest("Invalid redirect_uri.")

    if not scope:
        return HttpResponseBadRequest("Missing scope.")

    requested_scopes = set(scope.split())
    supported_scopes = set(settings.OAUTH2_SERVER_SUPPORTED_SCOPES)
    unsupported_scopes = requested_scopes - supported_scopes

    if unsupported_scopes:
        return HttpResponseBadRequest("Unsupported scope.")

    if not state:
        return HttpResponseBadRequest("Missing state.")

    resource_owner = get_resource_owner(request=request)

    if resource_owner is None:
        if request.method == "GET":
            login_path = reverse("cookie_auth:login")
            query_string = urlencode({"next": request.get_full_path()})

            return redirect(f"{login_path}?{query_string}")

        return HttpResponse(
            "Resource owner is not authenticated.",
            status=401,
        )

    has_consent = OAuth2Consent.objects.filter(
        resource_owner=resource_owner,
        client=client,
        scope=scope,
        revoked_at__isnull=True,
    ).exists()

    if not has_consent:
        return HttpResponseForbidden("No active OAuth2 consent exists for this resource owner, " "client, and scope.")

    if request.method == "GET":
        return render(
            request=request,
            template_name="oauth2/authorize.html",
            context={
                "response_type": response_type,
                "client": client,
                "redirect_uri": redirect_uri,
                "scope": scope,
                "state": state,
                "resource_owner": resource_owner,
                "has_consent": has_consent,
            },
        )

    authorisation_code = generate_authorisation_code()
    code_hash = hash_authorisation_code(
        authorisation_code=authorisation_code,
    )
    expires_at = timezone.now() + timedelta(
        seconds=settings.OAUTH2_AUTHORISATION_CODE_TTL_SECONDS,
    )

    OAuth2AuthorisationCode.objects.create(
        resource_owner=resource_owner,
        client=client,
        code_hash=code_hash,
        redirect_uri=redirect_uri,
        scope=scope,
        expires_at=expires_at,
    )

    query_string = urlencode(
        {
            "code": authorisation_code,
            "state": state,
        }
    )

    return HttpResponseRedirect(f"{redirect_uri}?{query_string}")


@csrf_exempt
def token_view(request: HttpRequest) -> JsonResponse:  # noqa:C901
    """
    Exchange an OAuth2 authorisation code for an access token.

    This view represents the OAuth2 token endpoint. It is called through the
    back-channel by the OAuth2 client, not by browser redirect. The client
    authenticates with its client secret, and a usable authorisation code is
    consumed exactly once.


    Why csrf_exempt is used here

    The token endpoint is not a browser form protected by the user’s cookie session. It is a back-channel endpoint authenticated by:

    client_id + client_secret + authorisation code

    So CSRF middleware would get in the way of the demo token exchange.


    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A JSON response containing an access token or an OAuth2-style
        error response.
    :rtype: JsonResponse
    """

    if request.method != "POST":
        response = JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Token endpoint only supports POST.",
            },
            status=405,
        )
        response["Allow"] = "POST"
        return response

    grant_type = request.POST.get("grant_type")
    raw_authorisation_code = request.POST.get("code")
    redirect_uri = request.POST.get("redirect_uri")
    client_id = request.POST.get("client_id")
    client_secret = request.POST.get("client_secret")

    if grant_type != "authorization_code":
        return JsonResponse(
            {
                "error": "unsupported_grant_type",
                "error_description": "Only authorization_code is supported.",
            },
            status=400,
        )

    if not raw_authorisation_code:
        return JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Missing code.",
            },
            status=400,
        )

    if not redirect_uri:
        return JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Missing redirect_uri.",
            },
            status=400,
        )

    if not client_id:
        return JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Missing client_id.",
            },
            status=400,
        )

    if not client_secret:
        return JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Missing client_secret.",
            },
            status=400,
        )

    try:
        client = OAuth2Client.objects.get(
            client_id=client_id,
            is_active=True,
        )
    except OAuth2Client.DoesNotExist:
        return JsonResponse(
            {
                "error": "invalid_client",
                "error_description": "Unknown or inactive client.",
            },
            status=401,
        )

    if not verify_client_secret(
        client_secret=client_secret,
        client_secret_hash=client.client_secret_hash,
    ):
        return JsonResponse(
            {
                "error": "invalid_client",
                "error_description": "Invalid client secret.",
            },
            status=401,
        )

    code_hash = hash_authorisation_code(
        authorisation_code=raw_authorisation_code,
    )

    with transaction.atomic():
        try:
            authorisation_code = (
                OAuth2AuthorisationCode.objects.select_for_update()
                .select_related("resource_owner", "client")
                .get(code_hash=code_hash)
            )
        except OAuth2AuthorisationCode.DoesNotExist:
            return JsonResponse(
                {
                    "error": "invalid_grant",
                    "error_description": "Invalid authorisation code.",
                },
                status=400,
            )

        if authorisation_code.client != client:
            return JsonResponse(
                {
                    "error": "invalid_grant",
                    "error_description": "Authorisation code was not issued to this client.",
                },
                status=400,
            )

        if redirect_uri != authorisation_code.redirect_uri:
            return JsonResponse(
                {
                    "error": "invalid_grant",
                    "error_description": "redirect_uri does not match the original authorisation request.",
                },
                status=400,
            )

        if not authorisation_code.is_usable:
            return JsonResponse(
                {
                    "error": "invalid_grant",
                    "error_description": ("Authorisation code has expired or has already " "been used."),
                },
                status=400,
            )

        token_issued_at = timezone.now()
        access_token = generate_access_token()
        access_token_hash = hash_access_token(access_token=access_token)
        access_token_expires_at = token_issued_at + timedelta(
            seconds=settings.OAUTH2_ACCESS_TOKEN_TTL_SECONDS,
        )

        OAuth2AccessToken.objects.filter(
            resource_owner=authorisation_code.resource_owner,
            client=client,
            scope=authorisation_code.scope,
            revoked_at__isnull=True,
        ).update(
            revoked_at=token_issued_at,
        )

        OAuth2AccessToken.objects.create(
            resource_owner=authorisation_code.resource_owner,
            client=client,
            token_hash=access_token_hash,
            scope=authorisation_code.scope,
            expires_at=access_token_expires_at,
        )

        authorisation_code.mark_used()

    return JsonResponse(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": settings.OAUTH2_ACCESS_TOKEN_TTL_SECONDS,
            "scope": authorisation_code.scope,
        }
    )


def resource_me_view(request: HttpRequest) -> JsonResponse:
    """
    Return protected profile data for a valid OAuth2 access token.

    This view represents the OAuth2 protected resource endpoint. It expects a
    bearer access token, validates it against the authorisation server's stored
    token hash, and returns profile data for the associated resource owner.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A JSON response containing protected resource data or an error.
    :rtype: JsonResponse
    """

    if request.method != "GET":
        response = JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Resource endpoint only supports GET.",
            },
            status=405,
        )
        response["Allow"] = "GET"
        return response

    authorisation_header = request.headers.get("Authorization")

    if not authorisation_header:
        return JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Missing Authorization header.",
            },
            status=401,
        )

    bearer_prefix = "Bearer "

    if not authorisation_header.startswith(bearer_prefix):
        return JsonResponse(
            {
                "error": "invalid_request",
                "error_description": "Authorization header must use Bearer token.",
            },
            status=401,
        )

    raw_access_token = authorisation_header[len(bearer_prefix) :]
    token_hash = hash_access_token(access_token=raw_access_token)

    try:
        access_token = OAuth2AccessToken.objects.select_related("resource_owner", "client").get(token_hash=token_hash)
    except OAuth2AccessToken.DoesNotExist:
        return JsonResponse(
            {
                "error": "invalid_token",
                "error_description": "Unknown access token.",
            },
            status=401,
        )

    if not access_token.is_active:
        return JsonResponse(
            {
                "error": "invalid_token",
                "error_description": "Access token is expired or revoked.",
            },
            status=401,
        )

    if access_token.scope != "demo-profile":
        return JsonResponse(
            {
                "error": "insufficient_scope",
                "error_description": "Access token does not include demo-profile.",
            },
            status=403,
        )

    return JsonResponse(
        {
            "email": access_token.resource_owner.email,
            "display_name": access_token.resource_owner.display_name,
            "client": access_token.client.name,
            "scope": access_token.scope,
        }
    )


def me_view(request: HttpRequest) -> HttpResponse:
    """
    Render protected profile data using the stored OAuth2 client token.

    This view belongs to the demo OAuth2 client side. It loads the raw access
    token stored after the callback exchange, calls the protected resource
    endpoint with a bearer token, and renders the returned data.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A response containing protected profile data or an error message.
    :rtype: HttpResponse
    """

    resource_owner = get_resource_owner(request=request)

    if resource_owner is None:
        return HttpResponse(
            "Resource owner is not authenticated.",
            status=401,
        )

    try:
        client = OAuth2Client.objects.get(
            client_id=settings.OAUTH2_DEMO_CLIENT_ID,
            is_active=True,
        )
    except OAuth2Client.DoesNotExist:
        return HttpResponseBadRequest("Configured OAuth2 client is invalid.")

    client_token = (
        OAuth2ClientToken.objects.filter(
            resource_owner=resource_owner,
            client=client,
            scope=settings.OAUTH2_DEMO_SCOPE,
            revoked_at__isnull=True,
        )
        .order_by("-created_at")
        .first()
    )

    if client_token is None:
        return HttpResponse(
            "No stored OAuth2 client token exists. Complete the OAuth2 flow first.",
            status=401,
        )

    if not client_token.is_active:
        return HttpResponse(
            "Stored OAuth2 client token is expired or revoked.",
            status=401,
        )

    resource_url = request.build_absolute_uri(reverse("oauth2:resource_me"))

    resource_request = Request(
        url=resource_url,
        headers={
            "Authorization": f"{client_token.token_type} {client_token.access_token}",
        },
        method="GET",
    )

    try:
        with urlopen(resource_request, timeout=10) as resource_response:
            response_body = resource_response.read().decode("utf-8")
    except HTTPError as exc:
        error_body = exc.read().decode("utf-8")

        return HttpResponse(
            f"Protected resource endpoint returned an error: {error_body}",
            status=exc.code,
        )
    except URLError:
        return HttpResponse(
            "Could not reach protected resource endpoint.",
            status=502,
        )

    profile_data = json.loads(response_body)

    masked_access_token = f"{client_token.access_token[:8]}...{client_token.access_token[-8:]}"

    return render(
        request=request,
        template_name="oauth2/me.html",
        context={
            "resource_owner": resource_owner,
            "client": client,
            "scope": client_token.scope,
            "token_type": client_token.token_type,
            "masked_access_token": masked_access_token,
            "profile": profile_data,
        },
    )
