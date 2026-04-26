# authentication-from-first-principles

A Django-based from-first-principles implementation of cookie authentication, OAuth 2.0, and OpenID Connect to build a clear, working understanding of modern identity flows.

## Overview

This repository is an implementation of authentication and authorisation built from first principles using Django.

Rather than relying on existing frameworks or third-party libraries, each layer is implemented manually to demonstrate the practical implications of supporting the flows. The project progresses in stages, starting with simple cookie-based authentication and building up to a minimal OAuth 2.0 authorisation server, with OpenID Connect layered on top.

The intention is not to produce a production-ready identity provider, but to develop a clear model of the protocols, flows, and security considerations involved.

---

## What this project covers

The repository and commist are structured as a progression through three core areas:

### 1. Cookie-based authentication

A minimal implementation of session-based authentication using HTTP cookies. This includes:

- Login via username and password
- Server-side session storage
- Cookie handling (`HttpOnly`, `SameSite`, expiry, etc.)
- Basic session validation middleware

This stage focuses on understanding how identity is established and maintained across requests in a traditional web application.

---

### 2. OAuth 2.0 (authorisation)

A simplified OAuth 2.0 implementation, including:

- Authorisation Code flow implemented; PKCE is intentionally not implemented because this demo focuses on the confidential-client code exchange using `client_secret`.
- An authorisation server (`/authorize`, `/token`)
- A client application performing the redirect flow
- A resource server protected by access tokens

Tokens are initially opaque and stored server-side to make the control flow and trust boundaries explicit.

This stage focuses on delegated authorisation: allowing a client to act on behalf of a user without exposing credentials.

---

```mermaid

flowchart TD
    subgraph B["Browser"]
        B1["Open /oauth2/login/"]
        B2["Go to /oauth2/server/authorize/"]
        B3["Go to /oauth2/callback/?code=...&state=..."]
        B4["Submit 'Exchange code and save token'"]
    end

    subgraph C["Client app"]
        C1["Generate and store state"]
        C2["Build authorisation request"]
        C3["Read code and state"]
        C4["Validate state"]
        C5["POST code to /oauth2/server/token/"]
        C6["Receive and save access token"]
    end

    subgraph S["OAuth2 server"]
        S1["Validate request and consent"]
        S2["Issue authorisation code"]
        S3["Validate client and code"]
        S4["Issue access token"]
    end

    B1 --> C1
    C1 --> C2
    C2 -- "front-channel" --> B2
    B2 --> S1
    S1 --> S2
    S2 -- "front-channel" --> B3
    B3 --> C3
    C3 --> C4
    C4 --> B4
    B4 --> C5
    C5 -- "back-channel" --> S3
    S3 --> S4
    S4 -- "back-channel" --> C6

```

---

### 3. OpenID Connect (authentication layer)

An OpenID Connect layer built on top of the OAuth implementation, including:

- ID tokens (JWTs) for identity
- Basic claim handling (`sub`, `iss`, `aud`, etc.)
- UserInfo endpoint
- OIDC discovery (`.well-known/openid-configuration`) and JWKS are intentionally not implemented because this demo uses a fixed local issuer and simplified HS256 signing rather than provider metadata and public-key rotation.

---

## Non-goals

This is not intended to be production-ready. In particular, it deliberately omits or simplifies:

- Full security hardening
- Key rotation and lifecycle management
- Refresh tokens and advanced flows
- Consent screens and user management UX
- Compliance concerns (e.g. GDPR considerations)
- Integration with external identity providers

Where relevant, these are noted and discussed rather than fully implemented.

---

## Summary

This repository builds authentication and authorisation from the ground up:

- Cookie-based sessions for identity continuity
- OAuth 2.0 for delegated authorisation
- OpenID Connect for standardised authentication

It is intended as both a learning exercise and a discussion artefact.
