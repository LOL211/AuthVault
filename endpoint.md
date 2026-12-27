# AuthVault endpoints and security filters

This describes the current implementation in `src/main/java/org/kush/vaultyauth/config/AuthConfig.java`. Paths are relative to the configured issuer; the production issuer is set by `AUTHVAULT_ISSUER`.

The filter column names the **security chain** and the filters most relevant to each endpoint. The complete configured chains and their order are listed below. A filter may not match a particular request, and a filter that handles or rejects a request can stop the chain before later filters run. Authentication providers, token customizers, method-security checks, and service checks are identified separately; they are not servlet filters.

## Endpoints

| Method and path | Security chain and relevant filters/checks | Description |
| --- | --- | --- |
| `GET /api/public` | **API chain**. `BearerTokenAuthenticationFilter` processes a bearer token if one is supplied; `AuthorizationFilter` permits anonymous access. | Returns the RSA public key as Base64-encoded DER, not PEM or JWKS. |
| `POST /api/register` | **API chain**. Bearer authentication is optional, but a supplied token must be valid; `AuthorizationFilter` permits anonymous access. `RegisterService` validates the `client_id` header, public PKCE client configuration, registration permission, and input. | Registers a user in the app associated with the allowed public client. The JSON body contains `username`, `email`, and `password`. Returns `201` with `{"id":"<user UUID>"}`, not a token. The client ID is an identifier, not authentication. |
| `POST /api/user` | **API chain**. `BearerTokenAuthenticationFilter` validates the JWT; `AuthorizationFilter` and `@PreAuthorize` both require `SCOPE_userinfo`. `UserService` resolves the token subject's client ID to a confidential client-credentials registration and its app. | Bulk username lookup. Send a JSON array of user UUIDs; the response maps matching UUIDs to usernames. Only users belonging to the caller's app are returned. This is not OIDC UserInfo. |
| `GET /api/user` | **API chain**. `AuthorizationFilter` denies it; the controller also has `@PreAuthorize("denyAll()")`. | **Disabled.** The controller still exists, but this route is not available. Introspection supplies token status and claims instead; it does not return the user's email or username. |
| `GET /oauth2/authorize` | **Authorization-server chain**. Spring's `OAuth2AuthorizationCodeRequestPreValidationFilter` validates the request; `AppAuthorizationContextFilter` checks the mapped app, public client, exact redirect, PKCE settings, scopes, and session transaction. `AuthorizationFilter` requires an authenticated user; `OAuth2AuthorizationEndpointFilter` handles the authorization response. | Starts browser authorization code with S256 PKCE. An unauthenticated user is redirected to `/login`. A conflicting pending browser transaction returns `409`. |
| `POST /oauth2/authorize` | **Authorization-server chain**. `AppAuthorizationContextFilter` rejects POST attempts to start a new authorization. `AuthorizationFilter` requires a session; `OAuth2AuthorizationEndpointFilter` processes valid consent submissions. | Submits Spring's consent form when the registered client requires consent. The submitted state is bound to the saved authorization and authenticated principal. |
| `GET /login` | **Login chain**. `DefaultLoginPageGeneratingFilter` displays the form. `CsrfFilter` provides CSRF protection for the form submission. | Displays Spring's browser login form. Starting at `/login` alone does not establish an app login transaction. |
| `POST /login` | **Login chain**. `CsrfFilter` checks the CSRF token; `UsernamePasswordAuthenticationFilter` invokes `AppLoginAuthenticationProvider`. | Authenticates the email entered in the `username` field and the password against the app bound to the validated pending authorization. On success, the browser returns to that authorization request. |
| `POST /logout` | **Fallback chain**. `CsrfFilter` checks the CSRF token; `LogoutFilter` handles logout before the fallback `AuthorizationFilter` deny rule. | Spring's default browser logout invalidates the session and redirects to `/login?logout`. |
| `POST /oauth2/token` | **Authorization-server chain**. `OAuth2ClientAuthenticationFilter` authenticates the client as appropriate; `AuthorizationFilter` requires authentication; `OAuth2TokenEndpointFilter` and Spring's grant providers validate the request. `AppAccessTokenCustomizer` adds the required JWT claims. | Exchanges an authorization code and PKCE verifier, or issues a client-credentials access token. User JWTs carry the user UUID, app ID, granted scopes, `auth.vault`, and the app's backend audience. Client-credentials JWTs use `auth.vault`. Opaque access-token registrations are rejected. |
| `POST /oauth2/introspect` | **Authorization-server chain**. `OAuth2ClientAuthenticationFilter` authenticates the confidential caller; `AuthorizationFilter` requires authentication; `OAuth2TokenIntrospectionEndpointFilter` invokes `AppTokenIntrospectionProvider`. | Returns token status and claims to a client-credentials backend explicitly marked `introspection_allowed`. Only an active authorization-code user access token for the caller's app and backend audience is returned as active. Unknown, expired, revoked, cross-app, wrong-audience, and client-credentials tokens are returned inactive. |
| `GET /oauth2/jwks` | **Authorization-server chain**. `NimbusJwkSetEndpointFilter` handles the request and publishes the public JWK. | Public JWKS containing the public RSA signing key; no private key material is published. |

`GET /api/user` is distinct from introspection. The latter is for an authenticated resource server to check a token; it is not an endpoint for fetching a user profile.

## Configured filter chains

Spring Security selects the first matching chain. These are the filters reported at application startup, in configured order; request matching and short-circuiting determine which ones actually execute their endpoint logic.

### Authorization-server chain — order 0

Matches `/oauth2/jwks`, `/oauth2/introspect`, `/oauth2/authorize`, and `/oauth2/token`.

```text
DisableEncodeUrlFilter -> WebAsyncManagerIntegrationFilter -> SecurityContextHolderFilter
-> AuthorizationServerContextFilter -> HeaderWriterFilter -> CsrfFilter -> LogoutFilter
-> OAuth2AuthorizationServerMetadataEndpointFilter
-> OAuth2AuthorizationCodeRequestPreValidationFilter -> NimbusJwkSetEndpointFilter
-> AppAuthorizationContextFilter -> OAuth2ClientAuthenticationFilter
-> RequestCacheAwareFilter -> SecurityContextHolderAwareRequestFilter
-> AnonymousAuthenticationFilter -> ExceptionTranslationFilter -> AuthorizationFilter
-> OAuth2AuthorizationEndpointFilter -> OAuth2TokenEndpointFilter
-> OAuth2TokenIntrospectionEndpointFilter -> OAuth2TokenRevocationEndpointFilter
```

Spring's authorization-server configuration exempts its protocol endpoint requests from CSRF checks. Browser login is protected separately. Although metadata and revocation filters are present in this chain, their usual paths do not match the chain's configured paths and are not exposed.

### API chain — order 1

Matches `/api/**`. It is stateless and has CSRF disabled for these API routes.

```text
DisableEncodeUrlFilter -> WebAsyncManagerIntegrationFilter -> SecurityContextHolderFilter
-> HeaderWriterFilter -> LogoutFilter -> OAuth2ProtectedResourceMetadataFilter
-> BearerTokenAuthenticationFilter -> RequestCacheAwareFilter
-> SecurityContextHolderAwareRequestFilter -> AnonymousAuthenticationFilter
-> SessionManagementFilter -> ExceptionTranslationFilter -> AuthorizationFilter
```

For a supplied bearer JWT, the configured decoder checks the RSA signature, issuer, timestamp validity, a required expiry, and the `auth.vault` audience. Local JWT validation does not check token revocation. A valid audience alone does not grant the `userinfo` scope or access to another app's users.

### Login chain — order 2

Matches `/login`.

```text
DisableEncodeUrlFilter -> WebAsyncManagerIntegrationFilter -> SecurityContextHolderFilter
-> HeaderWriterFilter -> CsrfFilter -> LogoutFilter -> UsernamePasswordAuthenticationFilter
-> DefaultResourcesFilter -> DefaultLoginPageGeneratingFilter -> DefaultLogoutPageGeneratingFilter
-> RequestCacheAwareFilter -> SecurityContextHolderAwareRequestFilter
-> AnonymousAuthenticationFilter -> ExceptionTranslationFilter -> AuthorizationFilter
```

### Fallback chain — order 3

Matches all remaining paths.

```text
DisableEncodeUrlFilter -> WebAsyncManagerIntegrationFilter -> SecurityContextHolderFilter
-> HeaderWriterFilter -> CsrfFilter -> LogoutFilter -> RequestCacheAwareFilter
-> SecurityContextHolderAwareRequestFilter -> AnonymousAuthenticationFilter
-> ExceptionTranslationFilter -> AuthorizationFilter
```

The fallback authorization rule denies ordinary requests, while permitting internal error dispatches. `POST /logout` is the filter-handled exception described above. For example, `/oauth2/revoke`, OAuth/OIDC discovery, OIDC `/userinfo`, and `/actuator/health` are not currently exposed by these chains. The retired `/api/token` path is denied by the API chain.
