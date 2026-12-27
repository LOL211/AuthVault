# Running tests

Use JDK 27 and run `./gradlew test` (on Windows, `gradlew.bat test`). The Gradle wrapper downloads the required Gradle version if necessary.

Tests use the `test` profile, an isolated in-memory H2 database, and temporary generated RSA keys. No PostgreSQL server, configured client secrets, or local key files are needed.

The tests cover browser login, authorization code with PKCE, consent, client credentials, JWT claims and validation, authenticated introspection, app-scoped bulk user lookup, conflicting browser transactions, expired tokens, and revoked tokens. Some token-state checks seed authorizations directly in H2; browser-flow checks use the real OAuth endpoints. `GET /api/user` remains closed until its user-token authorization rules are implemented.
