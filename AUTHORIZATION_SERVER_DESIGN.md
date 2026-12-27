# Authorization server migration decisions

This document records decisions for the migration in `SPRING_AUTHORIZATION_SERVER_MIGRATION.md`. The migration is not complete until the protocol, security, and endpoint changes described there are implemented and verified.

## Applications and clients

- An application owns its users and can have separate public Flutter and confidential backend OAuth clients. Both clients are associated with the same application.
- User email and username are each unique within an application. Login uses the application and email, and the token subject is the stable user UUID.
- Client registrations, grants, redirects, scopes, secrets, application associations, and backend API audiences are database-backed. Apps, users, and clients are provisioned manually against a fresh database.
- Public clients use authorization code with PKCE and no client secret. Backend clients authenticate and use client credentials. Backend-only permissions, including `userinfo`, cannot be issued to user tokens.
- User authorization is based on the client and granted scopes, not a separate per-user scope assignment. Backends use the user subject to apply per-user access restrictions.

## Contracts and token recipients

- Registration remains `POST /api/register`, with the public OAuth client ID in the existing `client_id` header. Only public clients explicitly allowed to register users may be used. The ID is not a credential. A successful registration returns HTTP 201 and a JSON user ID, not an access token; the app then starts browser-based login.
- Spring owns `/oauth2/authorize`, `/oauth2/token`, token introspection, and JWKS. The custom `/api/token` endpoint and password grant are retired.
- Flutter sends its user access token to its application's Spring backend. User tokens must carry audiences identifying both AuthVault's user API and the intended backend API, with the backend mapping configured per app rather than hard-coded. Each backend must validate its intended audience.
- The backend authenticates to OAuth token introspection to check a user token and its scopes. Only confidential client-credentials clients explicitly marked `introspection_allowed` in `oauth2_client_app` may introspect. An active response requires the resource server, issuing client, and user to belong to the same app, and the token must contain that app's backend audience. Other tokens are reported inactive. Client-credentials access tokens use `auth.vault` as their AuthVault API audience; an app's backend audience must be distinct from it.
- `GET /api/user` remains a user-token endpoint; `POST /api/user` remains a backend-token endpoint requiring `userinfo`. The bulk lookup is limited to the caller's application. AuthVault must also validate the intended audience of tokens it accepts.
- For bulk lookup, the validated client-credentials token's subject is the client ID. Resolve that client to its current app through the registered-client and app mappings; do not use user IDs from the request as an app boundary. Locally validated JWTs are not checked for revocation, so do not reassign or reuse a client ID while its previously issued tokens may still be valid.

## Browser and operational boundaries

- App context is derived from a validated authorization transaction, not a login form field or unvalidated header. A session from another application cannot be silently reused: require a fresh app-bound sign-in. Concurrent conflicting login attempts must fail safely.
- Authorization starts use GET with an exact registered redirect URI and S256 PKCE. The browser session allows one pending login transaction; conflicting requests receive HTTP 409. User-facing `userinfo` and OIDC `openid` scopes are rejected. Access tokens must use Spring's self-contained JWT format; opaque token registrations are rejected.
- Use the existing RSA key pair, publish only public key material, and configure a stable issuer and key identifier. Private keys and deployment configuration stay outside version control.
- Target Java 27, Spring Boot 4.2, and a Gradle version that supports Java 27. The migration assumes a fresh database and does not include compatibility migrations. Automated token and introspection checks use the isolated test profile; see `TESTING.md`.
