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
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import tools.jackson.databind.json.JsonMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class TokenSecurityIntegrationTests extends LocalTestSupport {
    private static final String API_AUDIENCE = "auth.vault";
    private static final String BACKEND_AUDIENCE = "urn:example:backend-a";
    private static final String ISSUER = "http://localhost:8080";
    private static final String SECRET = "local-test-secret";
    private static final Set<String> USER_SCOPES = Set.of("profile", "read");

    @LocalServerPort
    int port;
    @Autowired JdbcOperations jdbc;
    @Autowired RegisteredClientRepository clients;
    @Autowired OAuth2AuthorizationService authorizations;
    @Autowired PasswordEncoder passwords;
    @Autowired OAuth2TokenCustomizer<JwtEncodingContext> customizer;
    @Autowired JwtDecoder decoder;

    private final UUID appA = UUID.randomUUID();
    private final UUID appB = UUID.randomUUID();
    private final UUID userA = UUID.randomUUID();
    private RegisteredClient publicClient;
    private RegisteredClient otherPublicClient;
    private RegisteredClient backendA;
    private RegisteredClient backendB;
    private RegisteredClient disabledBackend;
    private JwtEncoder encoder;

    @BeforeAll
    void provision() {
        jdbc.update("INSERT INTO auth_app(id, name, backend_audience) VALUES (?, ?, ?)", appA, "App A", BACKEND_AUDIENCE);
        jdbc.update("INSERT INTO auth_app(id, name, backend_audience) VALUES (?, ?, ?)", appB, "App B", "urn:example:backend-b");
        jdbc.update("INSERT INTO users(id, username, email, password, app_id) VALUES (?, ?, ?, ?, ?)",
                userA, "alice", "alice@example.test", passwords.encode("unused"), appA);

        publicClient = publicClient("flutter-a", appA);
        otherPublicClient = publicClient("flutter-b", appB);
        backendA = backend("backend-a", appA, true);
        backendB = backend("backend-b", appB, true);
        disabledBackend = backend("backend-disabled", appA, false);

        RSAKey signingKey = new RSAKey.Builder((RSAPublicKey) KEYS.getPublic())
                .privateKey((RSAPrivateKey) KEYS.getPrivate()).build();
        encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(signingKey)));
    }

    @Test
    void generatedUserJwtHasIdentityAppAudiencesAndGrantedScopes() {
        Jwt jwt = generateUserToken(publicClient, userA, USER_SCOPES);
        assertEquals(userA.toString(), jwt.getSubject());
        assertEquals(appA.toString(), jwt.getClaimAsString("app_id"));
        assertEquals(List.of(API_AUDIENCE, BACKEND_AUDIENCE), jwt.getAudience());
        assertEquals(USER_SCOPES, Set.copyOf(jwt.getClaimAsStringList("scope")));
        assertEquals(userA.toString(), decoder.decode(jwt.getTokenValue()).getSubject());
    }

    @Test
    void userJwtCannotBeIssuedForAnotherAppOrBackendOnlyScope() {
        assertThrows(OAuth2AuthenticationException.class, () -> generateUserToken(otherPublicClient, userA, USER_SCOPES));
        assertThrows(OAuth2AuthenticationException.class, () -> generateUserToken(publicClient, userA, Set.of("userinfo")));
        assertThrows(OAuth2AuthenticationException.class, () -> generateUserToken(backendA, userA, USER_SCOPES));
    }

    @Test
    void refreshedUserJwtKeepsTheAppAudienceAndGrantedScopes() {
        var principal = UsernamePasswordAuthenticationToken.authenticated(userA.toString(), "", List.of());
        var authorization = OAuth2Authorization.withRegisteredClient(publicClient).principalName(userA.toString())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).authorizedScopes(USER_SCOPES).build();
        var generator = new JwtGenerator(encoder);
        generator.setJwtCustomizer(customizer);
        Jwt jwt = generator.generate(DefaultOAuth2TokenContext.builder().registeredClient(publicClient).principal(principal)
                .authorizationServerContext(serverContext()).authorization(authorization).authorizedScopes(USER_SCOPES)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN).authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN).build());
        assertNotNull(jwt);
        assertEquals(userA.toString(), jwt.getSubject());
        assertEquals(appA.toString(), jwt.getClaimAsString("app_id"));
        assertEquals(List.of(API_AUDIENCE, BACKEND_AUDIENCE), jwt.getAudience());
        assertEquals(USER_SCOPES, Set.copyOf(jwt.getClaimAsStringList("scope")));
    }

    @Test
    void generatedClientCredentialsJwtIsForAuthVault() throws Exception {
        JwtGenerator generator = new JwtGenerator(encoder);
        generator.setJwtCustomizer(customizer);
        var clientPrincipal = new OAuth2ClientAuthenticationToken(backendA, ClientAuthenticationMethod.CLIENT_SECRET_BASIC, "");
        Jwt jwt = generator.generate(DefaultOAuth2TokenContext.builder()
                .registeredClient(backendA).principal(clientPrincipal).authorizationServerContext(serverContext())
                .authorizedScopes(Set.of("userinfo")).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build());
        assertNotNull(jwt);
        assertEquals(List.of(API_AUDIENCE), jwt.getAudience());
        assertEquals(List.of("userinfo"), jwt.getClaimAsStringList("scope"));
        OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(),
                jwt.getIssuedAt(), jwt.getExpiresAt(), Set.of("userinfo"));
        authorizations.save(OAuth2Authorization.withRegisteredClient(backendA).principalName(backendA.getClientId())
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).authorizedScopes(Set.of("userinfo"))
                .token(token, metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, jwt.getClaims())).build());
        assertNotNull(authorizations.findByToken(jwt.getTokenValue(), OAuth2TokenType.ACCESS_TOKEN));
        assertInactive(introspect(backendA.getClientId(), SECRET, jwt.getTokenValue()));
    }

    @Test
    void apiDecoderRejectsWrongAudienceIssuerExpiredAndMalformedTokens() throws Exception {
        assertThrows(JwtException.class, () -> decoder.decode(signedToken("other-api", ISSUER, Instant.now().plusSeconds(120))));
        assertThrows(JwtException.class, () -> decoder.decode(signedToken(API_AUDIENCE, "http://wrong-issuer", Instant.now().plusSeconds(120))));
        assertThrows(JwtException.class, () -> decoder.decode(signedToken(API_AUDIENCE, ISSUER, Instant.now().minusSeconds(120))));
        assertThrows(JwtException.class, () -> decoder.decode(signedToken(API_AUDIENCE, ISSUER, null)));
        assertThrows(JwtException.class, () -> decoder.decode("not-a-jwt"));

        var noAudience = JwtClaimsSet.builder().issuer(ISSUER).subject(userA.toString())
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(120)).build();
        assertThrows(JwtException.class, () -> decoder.decode(encoder.encode(JwtEncoderParameters.from(noAudience)).getTokenValue()));

        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var otherKeys = generator.generateKeyPair();
        var otherKey = new RSAKey.Builder((RSAPublicKey) otherKeys.getPublic())
                .privateKey((RSAPrivateKey) otherKeys.getPrivate()).build();
        var otherEncoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(otherKey)));
        var claims = JwtClaimsSet.builder().issuer(ISSUER).subject(userA.toString()).audience(List.of(API_AUDIENCE))
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(120)).build();
        String wrongSignature = otherEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
        assertThrows(JwtException.class, () -> decoder.decode(wrongSignature));
    }

    @Test
    void authorizedBackendCanIntrospectActiveUserToken() throws Exception {
        String value = storeToken("active", List.of(API_AUDIENCE, BACKEND_AUDIENCE), Instant.now().plusSeconds(300), false);
        var response = introspect(backendA.getClientId(), SECRET, value);
        assertEquals(200, response.statusCode());
        var body = JsonMapper.builder().build().readTree(response.body());
        assertTrue(body.path("active").asBoolean(), response.body());
        assertEquals(userA.toString(), body.path("sub").asString());
        assertEquals(appA.toString(), body.path("app_id").asString());
        assertTrue(body.path("aud").valueStream().anyMatch(audience -> BACKEND_AUDIENCE.equals(audience.asString())));
        assertEquals(USER_SCOPES, Set.of(body.path("scope").asString().split(" ")));
    }

    @Test
    void generatedUserJwtCanBePersistedAndIntrospected() throws Exception {
        Jwt jwt = generateUserToken(publicClient, userA, USER_SCOPES);
        OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, jwt.getTokenValue(),
                jwt.getIssuedAt(), jwt.getExpiresAt(), USER_SCOPES);
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(publicClient)
                .principalName(userA.toString()).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(USER_SCOPES).token(token,
                        metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, jwt.getClaims())).build();
        authorizations.save(authorization);

        var response = introspect(backendA.getClientId(), SECRET, jwt.getTokenValue());
        assertEquals(200, response.statusCode(), response.body());
        assertTrue(response.body().contains("\"active\":true"), response.body());
        assertTrue(response.body().contains(BACKEND_AUDIENCE), response.body());
    }

    @Test
    void introspectionHidesCrossAppAndUnapprovedTokens() throws Exception {
        String value = storeToken("cross-app", List.of(API_AUDIENCE, BACKEND_AUDIENCE), Instant.now().plusSeconds(300), false);
        assertInactive(introspect(backendB.getClientId(), SECRET, value));
        assertInactive(introspect(disabledBackend.getClientId(), SECRET, value));
        String wrongAudience = storeToken("wrong-audience", List.of(API_AUDIENCE), Instant.now().plusSeconds(300), false);
        assertInactive(introspect(backendA.getClientId(), SECRET, wrongAudience));
    }

    @Test
    void introspectionHidesExpiredRevokedAndUnknownTokens() throws Exception {
        String expired = storeToken("expired", List.of(API_AUDIENCE, BACKEND_AUDIENCE), Instant.now().minusSeconds(120), false);
        String revoked = storeToken("revoked", List.of(API_AUDIENCE, BACKEND_AUDIENCE), Instant.now().plusSeconds(300), true);
        assertInactive(introspect(backendA.getClientId(), SECRET, expired));
        assertInactive(introspect(backendA.getClientId(), SECRET, revoked));
        assertInactive(introspect(backendA.getClientId(), SECRET, "malformed.unknown.token"));
    }

    @Test
    void introspectionRequiresValidConfidentialClientCredentials() throws Exception {
        String value = storeToken("credentials", List.of(API_AUDIENCE, BACKEND_AUDIENCE), Instant.now().plusSeconds(300), false);
        assertEquals(401, introspect(backendA.getClientId(), "wrong-secret", value).statusCode());
        assertEquals(401, introspect(null, null, value).statusCode());
        int publicStatus = introspect(publicClient.getClientId(), "", value).statusCode();
        assertTrue(publicStatus == 400 || publicStatus == 401, "Public client status: " + publicStatus);
    }

    private RegisteredClient publicClient(String id, UUID app) {
        RegisteredClient client = RegisteredClient.withId(id).clientId(id)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://example.test/callback")
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .scope("profile").scope("read").build();
        clients.save(client);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id) VALUES (?, ?)", id, app);
        return client;
    }

    private RegisteredClient backend(String id, UUID app, boolean allowed) {
        RegisteredClient client = RegisteredClient.withId(id).clientId(id).clientSecret(passwords.encode(SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("userinfo").build();
        clients.save(client);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id, introspection_allowed) VALUES (?, ?, ?)",
                id, app, allowed);
        return client;
    }

    private Jwt generateUserToken(RegisteredClient client, UUID user, Set<String> scopes) {
        JwtGenerator generator = new JwtGenerator(encoder);
        generator.setJwtCustomizer(customizer);
        var principal = UsernamePasswordAuthenticationToken.authenticated(user.toString(), "", List.of());
        return generator.generate(DefaultOAuth2TokenContext.builder().registeredClient(client).principal(principal)
                .authorizationServerContext(serverContext()).authorizedScopes(scopes).tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).build());
    }

    private AuthorizationServerContext serverContext() {
        return new AuthorizationServerContext() {
            @Override
            public String getIssuer() {
                return ISSUER;
            }

            @Override
            public AuthorizationServerSettings getAuthorizationServerSettings() {
                return AuthorizationServerSettings.builder().issuer(ISSUER).build();
            }
        };
    }

    private String signedToken(String audience, String issuer, Instant expiry) {
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder().issuer(issuer).subject(userA.toString())
                .audience(List.of(audience)).issuedAt(Instant.now().minusSeconds(300));
        if (expiry != null) {
            claims.expiresAt(expiry);
        }
        return encoder.encode(JwtEncoderParameters.from(claims.build())).getTokenValue();
    }

    private String storeToken(String label, List<String> audiences, Instant expiresAt, boolean invalidated) {
        String value = label + "-" + UUID.randomUUID();
        Instant issuedAt = Instant.now().minusSeconds(600);
        OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, value, issuedAt, expiresAt, USER_SCOPES);
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", userA.toString());
        claims.put("app_id", appA.toString());
        claims.put("aud", new ArrayList<>(audiences));
        claims.put("scope", new HashSet<>(USER_SCOPES));
        claims.put("iss", ISSUER);
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(publicClient)
                .principalName(userA.toString()).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(USER_SCOPES).token(token, metadata -> {
                    metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims);
                    metadata.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, invalidated);
                }).build();
        authorizations.save(authorization);
        return value;
    }

    private HttpResponse<String> introspect(String client, String secret, String token) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/oauth2/introspect"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("token=" + URLEncoder.encode(token, StandardCharsets.UTF_8)));
        if (client != null) {
            String basic = Base64.getEncoder().encodeToString((client + ":" + secret).getBytes(StandardCharsets.UTF_8));
            request.header("Authorization", "Basic " + basic);
        }
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static void assertInactive(HttpResponse<String> response) {
        assertEquals(200, response.statusCode(), response.body());
        assertEquals("{\"active\":false}", response.body());
    }
}
