package org.kush.vaultyauth;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class BulkUserLookupIntegrationTests extends LocalTestSupport {
    private static final String SECRET = "local-backend-secret";
    private static final String ISSUER = "http://localhost:8080";
    private static final String AUDIENCE = "auth.vault";
    private final String suffix = UUID.randomUUID().toString();
    private final UUID appA = UUID.randomUUID();
    private final UUID appB = UUID.randomUUID();
    private final UUID userA = UUID.randomUUID();
    private final UUID userB = UUID.randomUUID();
    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort int port;
    @Autowired JdbcOperations jdbc;
    @Autowired RegisteredClientRepository clients;
    @Autowired PasswordEncoder passwords;

    private String backendA;
    private String backendB;
    private String publicClientId;
    private JwtEncoder encoder;

    @BeforeAll
    void provision() {
        backendA = "bulk-backend-a-" + suffix;
        backendB = "bulk-backend-b-" + suffix;
        publicClientId = "bulk-public-" + suffix;
        jdbc.update("INSERT INTO auth_app(id, name, backend_audience) VALUES (?, ?, ?)", appA, "App A", "urn:bulk:a:" + suffix);
        jdbc.update("INSERT INTO auth_app(id, name, backend_audience) VALUES (?, ?, ?)", appB, "App B", "urn:bulk:b:" + suffix);
        jdbc.update("INSERT INTO users(id, username, email, password, app_id) VALUES (?, ?, ?, ?, ?)",
                userA, "alice", "alice@example.test", passwords.encode("unused"), appA);
        jdbc.update("INSERT INTO users(id, username, email, password, app_id) VALUES (?, ?, ?, ?, ?)",
                userB, "bob", "bob@example.test", passwords.encode("unused"), appB);
        backend(backendA, appA);
        backend(backendB, appB);
        var publicClient = RegisteredClient.withId("internal-public-" + suffix).clientId(publicClientId)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://client.example.test/callback")
                .clientSettings(ClientSettings.builder().requireProofKey(true).build()).scope("profile").build();
        clients.save(publicClient);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id) VALUES (?, ?)", publicClient.getId(), appA);
        RSAKey signingKey = new RSAKey.Builder((RSAPublicKey) KEYS.getPublic())
                .privateKey((RSAPrivateKey) KEYS.getPrivate()).build();
        encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(signingKey)));
    }

    @Test
    void backendLookupReturnsOnlyUsersInItsOwnApp() throws Exception {
        String tokenA = clientToken(backendA, "userinfo");
        String tokenB = clientToken(backendB, "userinfo");
        var responseA = lookup(tokenA, List.of(userA, userB, UUID.randomUUID()));
        var responseB = lookup(tokenB, List.of(userA, userB));
        assertEquals(200, responseA.statusCode(), responseA.body());
        assertEquals(200, responseB.statusCode(), responseB.body());
        var bodyA = JsonMapper.builder().build().readTree(responseA.body());
        var bodyB = JsonMapper.builder().build().readTree(responseB.body());
        assertEquals(1, bodyA.size());
        assertEquals("alice", bodyA.path(userA.toString()).asString());
        assertEquals(1, bodyB.size());
        assertEquals("bob", bodyB.path(userB.toString()).asString());
        assertEquals("{}", lookup(tokenA, List.of(userB)).body());
        assertEquals("{}", lookup(tokenA, List.of()).body());
    }

    @Test
    void missingScopeOrUserTokenCannotUseBulkLookup() throws Exception {
        assertEquals(403, lookup(clientToken(backendA, "other"), List.of(userA)).statusCode());
        String userToken = signedToken(userA.toString(), "profile", AUDIENCE, ISSUER, Instant.now().plusSeconds(120));
        assertEquals(403, lookup(userToken, List.of(userA)).statusCode());
        // Even a signed token with the scope cannot resolve a user or public client as a backend.
        assertEquals(403, lookup(signedToken(userA.toString(), "userinfo", AUDIENCE, ISSUER, Instant.now().plusSeconds(120)), List.of(userA)).statusCode());
        assertEquals(403, lookup(signedToken(publicClientId, "userinfo", AUDIENCE, ISSUER, Instant.now().plusSeconds(120)), List.of(userA)).statusCode());
    }

    @Test
    void unmappedOrMissingClientIsDenied() throws Exception {
        String id = "bulk-unmapped-" + suffix;
        RegisteredClient client = backend(id, appA);
        String token = clientToken(id, "userinfo");
        jdbc.update("DELETE FROM oauth2_client_app WHERE registered_client_id = ?", client.getId());
        assertEquals(403, lookup(token, List.of(userA)).statusCode());
        assertEquals(403, lookup(signedToken("unknown-client", "userinfo", AUDIENCE, ISSUER, Instant.now().plusSeconds(120)), List.of(userA)).statusCode());
        assertEquals(403, lookup(signedToken(null, "userinfo", AUDIENCE, ISSUER, Instant.now().plusSeconds(120)), List.of(userA)).statusCode());
    }

    @Test
    void bearerValidationRejectsInvalidOrWrongAudienceTokens() throws Exception {
        assertEquals(401, lookup(null, List.of(userA)).statusCode());
        assertEquals(401, lookup("not-a-jwt", List.of(userA)).statusCode());
        assertEquals(401, lookup(signedToken(backendA, "userinfo", "other-api", ISSUER, Instant.now().plusSeconds(120)), List.of(userA)).statusCode());
        assertEquals(401, lookup(signedToken(backendA, "userinfo", AUDIENCE, "http://other-issuer", Instant.now().plusSeconds(120)), List.of(userA)).statusCode());
        assertEquals(401, lookup(signedToken(backendA, "userinfo", AUDIENCE, ISSUER, Instant.now().minusSeconds(120)), List.of(userA)).statusCode());
    }

    private RegisteredClient backend(String clientId, UUID appId) {
        // Registered-client IDs and public client IDs are deliberately different.
        var client = RegisteredClient.withId("internal-" + clientId).clientId(clientId)
                .clientSecret(passwords.encode(SECRET)).clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("userinfo").scope("other").build();
        clients.save(client);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id) VALUES (?, ?)", client.getId(), appId);
        return client;
    }

    private String clientToken(String clientId, String scope) throws Exception {
        String basic = Base64.getEncoder().encodeToString((clientId + ":" + SECRET).getBytes(StandardCharsets.UTF_8));
        var request = HttpRequest.newBuilder(URI.create(base() + "/oauth2/token"))
                .header("Authorization", "Basic " + basic)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials&scope="
                        + URLEncoder.encode(scope, StandardCharsets.UTF_8))).build();
        var response = http.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        return JsonMapper.builder().build().readTree(response.body()).path("access_token").asString();
    }

    private HttpResponse<String> lookup(String token, List<UUID> ids) throws Exception {
        String body = JsonMapper.builder().build().writeValueAsString(ids);
        var request = HttpRequest.newBuilder(URI.create(base() + "/api/user"))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String signedToken(String subject, String scope, String audience, String issuer, Instant expiry) {
        var claims = JwtClaimsSet.builder().issuer(issuer).audience(List.of(audience)).issuedAt(Instant.now().minusSeconds(300))
                .expiresAt(expiry).claim("scope", List.of(scope));
        if (subject != null) {
            claims.subject(subject);
        }
        return encoder.encode(JwtEncoderParameters.from(claims.build())).getTokenValue();
    }

    private String base() {
        return "http://localhost:" + port;
    }
}
