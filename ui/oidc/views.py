# oidc/views.py

import hmac
import json
import time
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
from oidc.crypto import (
    generate_access_token,
    generate_authorisation_code,
    generate_authorisation_state,
    generate_nonce,
    hash_access_token,
    hash_authorisation_code,
    verify_client_secret,
)
from oidc.jwt import decode_jwt_without_verification, encode_jwt, verify_jwt_signature
from oidc.models import OIDCAccessToken, OIDCAuthorisationCode, OIDCClient, OIDCClientToken


def mask_token(token: str) -> str:
    """
    Return a masked token for display in demo pages.

    :param token: The raw token value.
    :type token: str
    :returns: A shortened masked representation of the token.
    :rtype: str
    """

    if len(token) <= 16:
        return "hidden"

    return f"{token[:8]}...{token[-8:]}"


def get_resource_owner(request: HttpRequest) -> CookieUser | None:
    """
    Return the authenticated resource owner for the OIDC demo.

    This demo uses the completed cookie-auth module as the way the identity
    provider identifies the human user.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: The authenticated cookie user, or ``None``.
    :rtype: CookieUser | None
    """

    cookie_user = getattr(request, "cookie_user", None)

    if isinstance(cookie_user, CookieUser):
        return cookie_user

    return None


def login_view(request: HttpRequest) -> HttpResponseRedirect:
    """
    Start the OIDC demo by forcing cookie-auth resource-owner login.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A redirect response to the cookie-auth login page.
    :rtype: HttpResponseRedirect
    """

    next_path = reverse("oidc:login_start")
    login_path = reverse("cookie_auth:login")
    query_string = urlencode({"next": next_path})

    return redirect(f"{login_path}?{query_string}")


def login_start_view(request: HttpRequest) -> HttpResponse:
    """
    Render the OIDC authentication request step.

    This view runs after the resource owner has authenticated through the
    cookie-auth module. It generates state and nonce values, stores them in
    short-lived cookies, and displays the outgoing OIDC authentication request.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered OIDC authentication request step page.
    :rtype: HttpResponse
    """

    resource_owner = get_resource_owner(request=request)

    if resource_owner is None:
        return redirect("oidc:login")

    state = generate_authorisation_state()
    nonce = generate_nonce()

    context = {
        "response_type": "code",
        "client_id": settings.OIDC_DEMO_CLIENT_ID,
        "redirect_uri": settings.OIDC_DEMO_REDIRECT_URI,
        "scope": settings.OIDC_DEMO_SCOPE,
        "state": state,
        "nonce": nonce,
        "resource_owner": resource_owner,
    }

    response = render(
        request=request,
        template_name="oidc/login.html",
        context=context,
    )

    response.set_cookie(
        key=settings.OIDC_STATE_COOKIE_NAME,
        value=state,
        max_age=settings.OIDC_STATE_COOKIE_MAX_AGE_SECONDS,
        secure=settings.OIDC_STATE_COOKIE_SECURE,
        httponly=True,
        samesite="Lax",
        path="/",
    )
    response.set_cookie(
        key=settings.OIDC_NONCE_COOKIE_NAME,
        value=nonce,
        max_age=settings.OIDC_NONCE_COOKIE_MAX_AGE_SECONDS,
        secure=settings.OIDC_NONCE_COOKIE_SECURE,
        httponly=True,
        samesite="Lax",
        path="/",
    )

    return response


def callback_exchange_view(request: HttpRequest) -> HttpResponse:  # noqa: C901
    """
    Exchange an OIDC authorisation code and store the received token set.

    This view belongs to the demo OIDC client side. It receives the
    authorisation code from the callback page, calls the token endpoint through
    a server-side back-channel request, validates the returned ID token, and
    stores the returned tokens for later demo pages.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered token exchange page or an error response.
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
    stored_nonce = request.COOKIES.get(settings.OIDC_NONCE_COOKIE_NAME)

    if not authorisation_code:
        return HttpResponseBadRequest("Missing authorisation code.")

    if not stored_nonce:
        return HttpResponseBadRequest("Missing stored OIDC nonce.")

    try:
        client = OIDCClient.objects.get(
            client_id=settings.OIDC_DEMO_CLIENT_ID,
            is_active=True,
        )
    except OIDCClient.DoesNotExist:
        return HttpResponseBadRequest("Configured OIDC client is invalid.")

    token_url = request.build_absolute_uri(reverse("oidc:token"))

    request_body = urlencode(
        {
            "grant_type": "authorization_code",
            "code": authorisation_code,
            "redirect_uri": settings.OIDC_DEMO_REDIRECT_URI,
            "client_id": settings.OIDC_DEMO_CLIENT_ID,
            "client_secret": settings.OIDC_DEMO_CLIENT_SECRET,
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
            f"OIDC token endpoint returned an error: {error_body}",
            status=exc.code,
        )
    except URLError:
        return HttpResponse(
            "Could not reach OIDC token endpoint.",
            status=502,
        )

    token_payload = json.loads(response_body)

    access_token = token_payload.get("access_token")
    id_token = token_payload.get("id_token")
    token_type = token_payload.get("token_type")
    expires_in = token_payload.get("expires_in")
    scope = token_payload.get("scope")

    if not isinstance(access_token, str):
        return HttpResponseBadRequest("Token response missing access_token.")

    if not isinstance(id_token, str):
        return HttpResponseBadRequest("Token response missing id_token.")

    if not isinstance(token_type, str):
        return HttpResponseBadRequest("Token response missing token_type.")

    if not isinstance(expires_in, int):
        return HttpResponseBadRequest("Token response missing expires_in.")

    if not isinstance(scope, str):
        return HttpResponseBadRequest("Token response missing scope.")

    if not verify_jwt_signature(token=id_token):
        return HttpResponseBadRequest("Invalid ID token signature.")

    try:
        id_token_claims = decode_jwt_without_verification(token=id_token)
    except ValueError as exc:
        return HttpResponseBadRequest(str(exc))

    now_timestamp = int(time.time())

    if id_token_claims.get("iss") != settings.OIDC_ISSUER:
        return HttpResponseBadRequest("Invalid ID token issuer.")

    if id_token_claims.get("aud") != settings.OIDC_DEMO_CLIENT_ID:
        return HttpResponseBadRequest("Invalid ID token audience.")

    if id_token_claims.get("nonce") != stored_nonce:
        return HttpResponseBadRequest("Invalid ID token nonce.")

    exp = id_token_claims.get("exp")

    if not isinstance(exp, int):
        return HttpResponseBadRequest("ID token exp claim is invalid.")

    if now_timestamp >= exp:
        return HttpResponseBadRequest("ID token has expired.")

    token_stored_at = timezone.now()
    expires_at = token_stored_at + timedelta(seconds=expires_in)

    with transaction.atomic():
        OIDCClientToken.objects.filter(
            resource_owner=resource_owner,
            client=client,
            scope=scope,
            revoked_at__isnull=True,
        ).update(
            revoked_at=token_stored_at,
        )

        OIDCClientToken.objects.create(
            resource_owner=resource_owner,
            client=client,
            access_token=access_token,
            id_token=id_token,
            token_type=token_type,
            scope=scope,
            expires_at=expires_at,
        )

    response = render(
        request=request,
        template_name="oidc/callback_exchange.html",
        context={
            "resource_owner": resource_owner,
            "client": client,
            "token_type": token_type,
            "scope": scope,
            "expires_in": expires_in,
            "masked_access_token": mask_token(token=access_token),
            "masked_id_token": mask_token(token=id_token),
            "id_token_claims": id_token_claims,
        },
    )
    response.delete_cookie(
        key=settings.OIDC_NONCE_COOKIE_NAME,
        path="/",
    )

    return response


def callback_view(request: HttpRequest) -> HttpResponse:
    """
    Handle the demo OIDC client callback.

    The callback receives the authorisation code and state from the OIDC
    provider. Before the code can be exchanged, the client validates that the
    returned state matches the state value stored when the OIDC flow was
    started. The stored nonce is retained for later ID token validation.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered callback page or a bad request response.
    :rtype: HttpResponse
    """

    authorisation_code = request.GET.get("code")
    returned_state = request.GET.get("state")
    stored_state = request.COOKIES.get(settings.OIDC_STATE_COOKIE_NAME)
    stored_nonce = request.COOKIES.get(settings.OIDC_NONCE_COOKIE_NAME)

    if not authorisation_code:
        return HttpResponseBadRequest("Missing authorisation code.")

    if not returned_state:
        return HttpResponseBadRequest("Missing state.")

    if not stored_state:
        return HttpResponseBadRequest("Missing stored OIDC state.")

    if not stored_nonce:
        return HttpResponseBadRequest("Missing stored OIDC nonce.")

    if not hmac.compare_digest(returned_state, stored_state):
        invalid_response = HttpResponseBadRequest("Invalid OIDC state.")
        invalid_response.delete_cookie(
            key=settings.OIDC_STATE_COOKIE_NAME,
            path="/",
        )
        invalid_response.delete_cookie(
            key=settings.OIDC_NONCE_COOKIE_NAME,
            path="/",
        )
        return invalid_response

    response = render(
        request=request,
        template_name="oidc/callback.html",
        context={
            "authorisation_code": authorisation_code,
            "returned_state": returned_state,
            "stored_state": stored_state,
            "stored_nonce": stored_nonce,
        },
    )
    response.delete_cookie(
        key=settings.OIDC_STATE_COOKIE_NAME,
        path="/",
    )

    return response


def me_view(request: HttpRequest) -> HttpResponse:
    """
    Render the demo OIDC identity page.

    This view belongs to the demo OIDC client side. It loads the most recent
    stored OIDC token set for the authenticated cookie user, validates the
    stored ID token again, decodes its claims, and renders the identity
    information accepted by the client.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A rendered OIDC identity page or an error response.
    :rtype: HttpResponse
    """

    resource_owner = get_resource_owner(request=request)

    if resource_owner is None:
        return HttpResponse(
            "Resource owner is not authenticated.",
            status=401,
        )

    try:
        client = OIDCClient.objects.get(
            client_id=settings.OIDC_DEMO_CLIENT_ID,
            is_active=True,
        )
    except OIDCClient.DoesNotExist:
        return HttpResponseBadRequest("Configured OIDC client is invalid.")

    client_token = (
        OIDCClientToken.objects.filter(
            resource_owner=resource_owner,
            client=client,
            scope=settings.OIDC_DEMO_SCOPE,
            revoked_at__isnull=True,
        )
        .order_by("-created_at")
        .first()
    )

    if client_token is None:
        return HttpResponse(
            "No stored OIDC client token exists. Complete the OIDC flow first.",
            status=401,
        )

    if not client_token.is_active:
        return HttpResponse(
            "Stored OIDC client token is expired or revoked.",
            status=401,
        )

    if not verify_jwt_signature(token=client_token.id_token):
        return HttpResponseBadRequest("Stored ID token signature is invalid.")

    try:
        id_token_claims = decode_jwt_without_verification(
            token=client_token.id_token,
        )
    except ValueError as exc:
        return HttpResponseBadRequest(str(exc))

    now_timestamp = int(time.time())

    if id_token_claims.get("iss") != settings.OIDC_ISSUER:
        return HttpResponseBadRequest("Stored ID token issuer is invalid.")

    if id_token_claims.get("aud") != settings.OIDC_DEMO_CLIENT_ID:
        return HttpResponseBadRequest("Stored ID token audience is invalid.")

    exp = id_token_claims.get("exp")

    if not isinstance(exp, int):
        return HttpResponseBadRequest("Stored ID token exp claim is invalid.")

    if now_timestamp >= exp:
        return HttpResponseBadRequest("Stored ID token has expired.")

    return render(
        request=request,
        template_name="oidc/me.html",
        context={
            "resource_owner": resource_owner,
            "client": client,
            "scope": client_token.scope,
            "token_type": client_token.token_type,
            "masked_access_token": mask_token(token=client_token.access_token),
            "masked_id_token": mask_token(token=client_token.id_token),
            "raw_id_token": client_token.id_token,
            "id_token_claims": id_token_claims,
            "subject_key": (f"{id_token_claims.get('iss')} | {id_token_claims.get('sub')}"),
        },
    )


def authorize_view(request: HttpRequest) -> HttpResponse:  # noqa: C901
    """
    Validate an OIDC authentication request and optionally issue a code.

    On ``GET``, this view validates the incoming OIDC authentication request and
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
    nonce = request_data.get("nonce")

    if response_type != "code":
        return HttpResponseBadRequest("Unsupported response_type.")

    if not client_id:
        return HttpResponseBadRequest("Missing client_id.")

    try:
        client = OIDCClient.objects.get(
            client_id=client_id,
            is_active=True,
        )
    except OIDCClient.DoesNotExist:
        return HttpResponseBadRequest("Unknown or inactive client_id.")

    if not redirect_uri:
        return HttpResponseBadRequest("Missing redirect_uri.")

    if redirect_uri != client.redirect_uri:
        return HttpResponseBadRequest("Invalid redirect_uri.")

    if not scope:
        return HttpResponseBadRequest("Missing scope.")

    requested_scopes = set(scope.split())
    supported_scopes = set(settings.OIDC_SERVER_SUPPORTED_SCOPES)
    unsupported_scopes = requested_scopes - supported_scopes

    if unsupported_scopes:
        return HttpResponseBadRequest("Unsupported scope.")

    if "openid" not in requested_scopes:
        return HttpResponseBadRequest("OIDC requests must include openid scope.")

    if not state:
        return HttpResponseBadRequest("Missing state.")

    if not nonce:
        return HttpResponseBadRequest("Missing nonce.")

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

    if request.method == "GET":
        return render(
            request=request,
            template_name="oidc/authorize.html",
            context={
                "response_type": response_type,
                "client": client,
                "redirect_uri": redirect_uri,
                "scope": scope,
                "state": state,
                "nonce": nonce,
                "resource_owner": resource_owner,
            },
        )

    authorisation_code = generate_authorisation_code()
    code_hash = hash_authorisation_code(
        authorisation_code=authorisation_code,
    )
    expires_at = timezone.now() + timedelta(
        seconds=settings.OIDC_AUTHORISATION_CODE_TTL_SECONDS,
    )

    OIDCAuthorisationCode.objects.create(
        resource_owner=resource_owner,
        client=client,
        code_hash=code_hash,
        redirect_uri=redirect_uri,
        scope=scope,
        nonce=nonce,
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
def token_view(request: HttpRequest) -> JsonResponse:  # noqa: C901
    """
    Exchange an OIDC authorisation code for tokens.

    This view represents the OIDC token endpoint. It validates the confidential
    client, consumes a usable authorisation code exactly once, issues an access
    token for protected-resource access, and issues an ID token for client-side
    identity.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A JSON response containing tokens or an OIDC-style error response.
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
        client = OIDCClient.objects.get(
            client_id=client_id,
            is_active=True,
        )
    except OIDCClient.DoesNotExist:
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
                OIDCAuthorisationCode.objects.select_for_update()
                .select_related("resource_owner", "client")
                .get(code_hash=code_hash)
            )
        except OIDCAuthorisationCode.DoesNotExist:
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
                    "error_description": ("Authorisation code was not issued to this client."),
                },
                status=400,
            )

        if redirect_uri != authorisation_code.redirect_uri:
            return JsonResponse(
                {
                    "error": "invalid_grant",
                    "error_description": ("redirect_uri does not match the original " "authentication request."),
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
            seconds=settings.OIDC_ACCESS_TOKEN_TTL_SECONDS,
        )

        OIDCAccessToken.objects.filter(
            resource_owner=authorisation_code.resource_owner,
            client=client,
            scope=authorisation_code.scope,
            revoked_at__isnull=True,
        ).update(
            revoked_at=token_issued_at,
        )

        OIDCAccessToken.objects.create(
            resource_owner=authorisation_code.resource_owner,
            client=client,
            token_hash=access_token_hash,
            scope=authorisation_code.scope,
            expires_at=access_token_expires_at,
        )

        now_timestamp = int(time.time())
        id_token_payload = {
            "iss": settings.OIDC_ISSUER,
            "sub": f"cookie-user:{authorisation_code.resource_owner.id}",
            "aud": client.client_id,
            "iat": now_timestamp,
            "exp": now_timestamp + settings.OIDC_ID_TOKEN_TTL_SECONDS,
            "nonce": authorisation_code.nonce,
            "email": authorisation_code.resource_owner.email,
            "name": authorisation_code.resource_owner.display_name,
        }
        id_token = encode_jwt(payload=id_token_payload)

        authorisation_code.mark_used()

    return JsonResponse(
        {
            "access_token": access_token,
            "id_token": id_token,
            "token_type": "Bearer",
            "expires_in": settings.OIDC_ACCESS_TOKEN_TTL_SECONDS,
            "scope": authorisation_code.scope,
        }
    )


def userinfo_view(request: HttpRequest) -> HttpResponse:
    """
    Handle the demo OpenID Connect UserInfo endpoint.

    :param request: The incoming HTTP request.
    :type request: HttpRequest
    :returns: A placeholder response for the OIDC UserInfo endpoint.
    :rtype: HttpResponse
    """

    return HttpResponse("OIDC UserInfo endpoint placeholder.")
