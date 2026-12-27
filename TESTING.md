# Running tests

Use JDK 27 and run `./gradlew test` (on Windows, `gradlew.bat test`). The Gradle wrapper downloads the required Gradle version if necessary.

Tests use the `test` profile, an isolated in-memory H2 database, and temporary generated RSA keys. No PostgreSQL server, configured client secrets, or local key files are needed.

The token security tests cover JWT claims and validation, as well as authenticated introspection, scopes, app and audience isolation, expired tokens, and revoked tokens. They generate and persist JWTs directly because the OAuth authorization and token endpoints are not enabled yet. Full browser login, authorization-code, redirect URI, and PKCE verifier flows still need end-to-end coverage once those endpoints are available.
