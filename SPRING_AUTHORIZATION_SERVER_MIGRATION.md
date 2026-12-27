# Spring Authorization Server migration plan

## Goal

Move OAuth protocol handling to Spring Authorization Server while keeping AuthVault's custom registration and user endpoints, database-backed application configuration, and existing RSA signing keys. This document is a plan only; it does not implement the migration.

## Agreed requirements

- Flutter registers users directly through `POST /api/register`, using a public app identifier. It cannot safely store a client secret; registration does not require `userinfo`.
- Flutter and its backend have separate public and confidential OAuth client registrations linked to the same app.
- After registration, Flutter signs in through the system browser using authorization code with PKCE. The registration API no longer mints an access token; the user may have to enter their credentials again in the browser.
- A user's email and username are each unique within an app, not globally. Password authentication must select the correct app before looking up the user.
- Backends use client credentials. Only appropriately authorized backend tokens can use the custom bulk user-lookup endpoint with the `userinfo` scope, and only for users in their own app. User and backend permissions remain separate and database-configured.
- Retain the custom user endpoints and RSA key pair. App and scope configuration must not be hard-coded per app.
- Assume a clean database; compatibility migrations for existing data are not required. Defer registration-abuse protections. Leave `BrunoTests/` untouched and do not add tests unless requested.

## Proposed architecture

### Apps, clients, and accounts

Introduce an explicit application/tenant identity and associate users with it. An app has separately registered OAuth clients for its public Flutter app and its confidential backend; client credentials must never be embedded in Flutter. Map both registrations to the same app where appropriate. Store client settings, redirect URIs, grant types, scopes, secrets and their app mapping in the database, with a single authoritative source for each setting.

Maintain non-null, database-enforced unique constraints on `(app_id, email)` and `(app_id, username)`, and use the app and email pair for registration and login. The registration identifier can be the public OAuth client ID if the server resolves it to an app and verifies that registration is allowed for that client. It is an identifier, not authentication or proof that the request comes from the genuine app.

The current model uses one `Client` as both app and OAuth client. Separate OAuth registrations distinguish a public Flutter client, which cannot authenticate with a secret and uses PKCE, from a confidential backend, which authenticates and uses client credentials. Both registrations can still map to the same app and its users. Finalize how identifiers are exposed and provisioned before changing the schema.

### Endpoint ownership

| Endpoint | Plan |
| --- | --- |
| `POST /api/register` | Keep custom. Resolve the app from an allowed public client ID, validate input, and create its user. Return a registration result rather than minting a token. |
| `GET /api/user` | Keep custom. Require a user access token and return that user's details. |
| `POST /api/user` | Keep custom bulk lookup, distinct from OIDC UserInfo. Require a backend client-credentials token and `userinfo`; return only users belonging to that backend's app. |
| `GET /api/public` | Keep existing public-key endpoint initially; expose a standard public JWKS endpoint for OAuth consumers. |
| `POST /api/token` | Replace custom password/client-credentials issuance with the Spring token endpoint. Decide the final path and remove any conflicting controller mapping. |
| Authorization and token endpoints | Spring handles authorization code with PKCE, client credentials, token issuance and relevant protocol errors. Enable OIDC/UserInfo only if explicitly needed; OIDC UserInfo is not the bulk endpoint. |

### Security and identity

- Configure ordered, non-overlapping authorization-server, API and browser security chains with a secure fallback. The existing matcher configuration leaves some routes outside the chains; eliminate those gaps.
- Enable browser sessions and CSRF protection for interactive login; make bearer-token API security stateless and configure CSRF appropriately for those API routes. Preserve safe redirect and session handling.
- Derive app context for login from the validated authorization request and registered client. Bind it to the login transaction and authenticated principal, not an arbitrary login form field or unvalidated header. Use a stable user UUID as the principal identity so duplicate emails remain unambiguous. Check existing browser sessions against the requested app to prevent silent cross-app reuse; explicitly handle concurrent login attempts for different apps.
- Load the existing RSA key pair into Spring's signing/JWK configuration; publish only public key material. Configure a stable issuer and key identifier, and plan for key rotation and private-key storage without exposing secrets.
- Configure resource-server JWT validation for signature, expiry, issuer and intended audience. Design token claims and authorization so user and client-credentials tokens cannot be confused; apply separate user/backend scopes and restrict `userinfo` to backend tokens. Enforce the caller's app boundary on bulk lookup rather than trusting supplied user IDs; the current bulk query is not app-scoped.
- Define audiences per protected API and app/client association, and require each receiving API to validate them. A public client ID alone is not an API access boundary.

## Migration steps

1. **Finalize the design.** Specify the application-to-OAuth-client mapping, identity and authorization boundaries, endpoint contracts, and login/session behavior.
2. **Align dependencies.** Choose a supported Spring Boot, Spring Security and Spring Authorization Server combination for the deployed JDK. Remove the explicitly pinned Spring Security 7 release candidate and other incompatible overrides as appropriate. Confirm the selected versions' APIs and support status.
3. **Update the fresh-database schema.** Model apps, users and registered public/confidential clients, their redirect URIs, grants and separate scope permissions. Provide persistent authorization and consent storage if needed, using Spring's supported services/schema or a deliberate adapter. Ensure settings do not drift between duplicate data stores. No production-data migration is assumed.
4. **Configure protocol infrastructure.** Add Spring Authorization Server, database-backed client and authorization services, issuer settings, existing RSA keys and public JWKS. Configure public PKCE clients and confidential client-credentials clients from database records. Use encoded backend secrets and exact registered redirect URI matching.
5. **Implement app-aware browser authentication.** Provide a login page and authentication provider that resolves the validated app context, looks up `(app, email)`, verifies the password and creates an app-bound principal. Handle session reuse and simultaneous authorization requests safely.
6. **Adapt custom endpoints.** Keep API registration and user lookup, stop issuing tokens from registration, and enforce user/client principal types, scopes and app boundaries. Decide how user-facing clients learn the new registration response and start PKCE.
7. **Replace custom token handling.** Retire the custom `/api/token` implementation and transition protected APIs from `TokenFilter` to resource-server validation and authorization. Configure distinct user and backend permissions, token claims and audiences; update downstream token consumers to match.
8. **Operational setup and rollout.** Configure HTTPS, the externally visible issuer and trusted proxy/forwarded-header behavior for EC2; provision clients, redirect URIs, scopes, secrets and keys securely through database-backed administration or a provisioning process. Coordinate Flutter and backend changes. Old tokens and the password grant are not assumed compatible.
9. **Verify before deployment.** Compile and start against a fresh database. Manually check registration and duplicate emails across apps, PKCE with valid/invalid redirects and verifiers, browser session isolation, backend client credentials, token validation and audience rejection, user/client scope separation, app-scoped bulk lookup, public key discovery and security-chain coverage. Check expired or malformed tokens and access-denied paths. Do not add or run automated tests without a separate request; do not modify Bruno files.
