package org.kush.vaultyauth;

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
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import tools.jackson.databind.json.JsonMapper;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AuthorizationFlowIntegrationTests extends LocalTestSupport {
    private static final String REDIRECT_URI = "https://client.example.test/callback";
    private static final String EMAIL = "same@example.test";
    private static final String PASSWORD_A = "password-for-app-a";
    private static final String PASSWORD_B = "password-for-app-b";
    private static final String BACKEND_SECRET = "backend-test-secret";
    private static final String VERIFIER = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    private static final Pattern CSRF = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"");

    @LocalServerPort int port;
    @Autowired JdbcOperations jdbc;
    @Autowired RegisteredClientRepository clients;
    @Autowired PasswordEncoder passwords;
    @Autowired JwtDecoder decoder;

    private final String suffix = UUID.randomUUID().toString();
    private final UUID appA = UUID.randomUUID();
    private final UUID appB = UUID.randomUUID();
    private final UUID userA = UUID.randomUUID();
    private final UUID userB = UUID.randomUUID();
    private String clientA;
    private String clientB;
    private String consentClient;
    private String backendA;
    private String audienceA;

    @BeforeAll
    void provision() {
        clientA = "browser-a-" + suffix;
        clientB = "browser-b-" + suffix;
        consentClient = "browser-consent-" + suffix;
        backendA = "resource-a-" + suffix;
        audienceA = "urn:browser-test:a:" + suffix;
        jdbc.update("INSERT INTO auth_app(id, name, backend_audience) VALUES (?, ?, ?)", appA, "App A", audienceA);
        jdbc.update("INSERT INTO auth_app(id, name, backend_audience) VALUES (?, ?, ?)", appB, "App B", "urn:browser-test:b:" + suffix);
        jdbc.update("INSERT INTO users(id, username, email, password, app_id) VALUES (?, ?, ?, ?, ?)",
                userA, "alice", EMAIL, passwords.encode(PASSWORD_A), appA);
        jdbc.update("INSERT INTO users(id, username, email, password, app_id) VALUES (?, ?, ?, ?, ?)",
                userB, "alice", EMAIL, passwords.encode(PASSWORD_B), appB);
        publicClient(clientA, appA, false);
        publicClient(clientB, appB, false);
        publicClient(consentClient, appA, true);
        RegisteredClient backend = RegisteredClient.withId(backendA).clientId(backendA)
                .clientSecret(passwords.encode(BACKEND_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("userinfo").build();
        clients.save(backend);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id, introspection_allowed) VALUES (?, ?, TRUE)",
                backendA, appA);
    }

    @Test
    void browserPkceLoginTokenAndIntrospectionWorkTogether() throws Exception {
        var browser = browser();
        String code = signInAndAuthorize(browser, clientA, PASSWORD_A, "state-a");
        var tokenResponse = exchange(browser, clientA, code, VERIFIER);
        assertEquals(200, tokenResponse.statusCode(), tokenResponse.body());
        var tokenBody = JsonMapper.builder().build().readTree(tokenResponse.body());
        String accessToken = tokenBody.path("access_token").asString();
        var jwt = decoder.decode(accessToken);
        assertEquals(userA.toString(), jwt.getSubject());
        assertEquals(appA.toString(), jwt.getClaimAsString("app_id"));
        assertEquals(List.of("auth.vault", audienceA), jwt.getAudience());
        assertTrue(jwt.getClaimAsStringList("scope").contains("profile"));

        var introspection = post(browser, base() + "/oauth2/introspect", Map.of("token", accessToken), basic(backendA, BACKEND_SECRET));
        assertEquals(200, introspection.statusCode(), introspection.body());
        var introspectionBody = JsonMapper.builder().build().readTree(introspection.body());
        assertTrue(introspectionBody.path("active").asBoolean(), introspection.body());
        assertEquals(userA.toString(), introspectionBody.path("sub").asString());
        assertEquals(400, exchange(browser, clientA, code, VERIFIER).statusCode());
        var apiRequest = HttpRequest.newBuilder(URI.create(base() + "/api/user"))
                .header("Authorization", "Bearer " + accessToken).GET().build();
        assertEquals(403, browser.send(apiRequest, HttpResponse.BodyHandlers.ofString()).statusCode());
        var bulkRequest = HttpRequest.newBuilder(URI.create(base() + "/api/user"))
                .header("Authorization", "Bearer " + accessToken).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("[\"" + userA + "\"]")).build();
        assertEquals(403, browser.send(bulkRequest, HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    @Test
    void wrongPkceVerifierAndInvalidAuthorizationRequestsAreRejected() throws Exception {
        var browser = browser();
        String code = signInAndAuthorize(browser, clientA, PASSWORD_A, "state-invalid-verifier");
        var wrongVerifier = exchange(browser, clientA, code, "wrong-verifier-abcdefghijklmnopqrstuvwxyz0123456789");
        assertEquals(400, wrongVerifier.statusCode(), wrongVerifier.body());

        var invalidRedirect = get(browser(), authorizationUrl(clientA, "https://evil.example.test/callback", "state-invalid", true));
        assertEquals(400, invalidRedirect.statusCode(), invalidRedirect.body());
        assertTrue(invalidRedirect.headers().firstValue("location").isEmpty());
        var missingChallenge = get(browser(), authorizationUrl(clientA, REDIRECT_URI, "state-no-pkce", false));
        assertTrue(missingChallenge.statusCode() == 400 || missingChallenge.statusCode() == 302);
        assertFalse(missingChallenge.headers().firstValue("location").orElse("").contains("/login"));
        if (missingChallenge.statusCode() == 302) {
            assertTrue(location(missingChallenge).contains("error="), location(missingChallenge));
        }
    }

    @Test
    void aDifferentAppRequiresFreshSignInAndUsesItsOwnUser() throws Exception {
        var browser = browser();
        String codeA = signInAndAuthorize(browser, clientA, PASSWORD_A, "first-app");
        assertEquals(200, exchange(browser, clientA, codeA, VERIFIER).statusCode());

        var secondRequest = get(browser, authorizationUrl(clientB, REDIRECT_URI, "second-app", true));
        assertEquals(302, secondRequest.statusCode(), secondRequest.body());
        assertTrue(location(secondRequest).contains("/login"));
        var loginPage = get(browser, base() + "/login");
        var wrongAppPassword = submitLogin(browser, loginPage.body(), PASSWORD_A);
        assertEquals(302, wrongAppPassword.statusCode());
        assertTrue(location(wrongAppPassword).contains("error"));
        var retryPage = get(browser, base() + "/login?error");
        var success = submitLogin(browser, retryPage.body(), PASSWORD_B);
        String codeB = codeFromRedirect(get(browser, location(success)), "second-app");
        var token = exchange(browser, clientB, codeB, VERIFIER);
        assertEquals(200, token.statusCode(), token.body());
        String jwt = JsonMapper.builder().build().readTree(token.body()).path("access_token").asString();
        assertEquals(userB.toString(), decoder.decode(jwt).getSubject());
        assertEquals(appB.toString(), decoder.decode(jwt).getClaimAsString("app_id"));
    }

    @Test
    void conflictingLoginTransactionsCannotReplaceTheOriginalApp() throws Exception {
        var browser = browser();
        var first = get(browser, authorizationUrl(clientA, REDIRECT_URI, "pending-a", true));
        assertTrue(location(first).contains("/login"));
        var conflicting = get(browser, authorizationUrl(clientB, REDIRECT_URI, "pending-b", true));
        assertEquals(409, conflicting.statusCode(), conflicting.body());
        var sameAppDifferentState = get(browser, authorizationUrl(clientA, REDIRECT_URI, "different-state", true));
        assertEquals(409, sameAppDifferentState.statusCode(), sameAppDifferentState.body());
        var page = get(browser, base() + "/login");
        var login = submitLogin(browser, page.body(), PASSWORD_A);
        String code = codeFromRedirect(get(browser, location(login)), "pending-a");
        var token = exchange(browser, clientA, code, VERIFIER);
        assertEquals(200, token.statusCode(), token.body());
        String jwt = JsonMapper.builder().build().readTree(token.body()).path("access_token").asString();
        assertEquals(userA.toString(), decoder.decode(jwt).getSubject());
    }

    @Test
    void simultaneousDifferentAppRequestsLeaveOnlyOneLoginTransaction() throws Exception {
        var browser = browser();
        assertEquals(200, get(browser, base() + "/login").statusCode());
        var requestA = HttpRequest.newBuilder(URI.create(authorizationUrl(clientA, REDIRECT_URI, "parallel-a", true))).GET().build();
        var requestB = HttpRequest.newBuilder(URI.create(authorizationUrl(clientB, REDIRECT_URI, "parallel-b", true))).GET().build();
        var futureA = browser.sendAsync(requestA, HttpResponse.BodyHandlers.ofString());
        var futureB = browser.sendAsync(requestB, HttpResponse.BodyHandlers.ofString());
        var responseA = futureA.join();
        var responseB = futureB.join();
        assertTrue((responseA.statusCode() == 302 && responseB.statusCode() == 409)
                || (responseA.statusCode() == 409 && responseB.statusCode() == 302));
        boolean wonA = responseA.statusCode() == 302;
        var page = get(browser, base() + "/login");
        var login = submitLogin(browser, page.body(), wonA ? PASSWORD_A : PASSWORD_B);
        String code = codeFromRedirect(get(browser, location(login)), wonA ? "parallel-a" : "parallel-b");
        var token = exchange(browser, wonA ? clientA : clientB, code, VERIFIER);
        assertEquals(200, token.statusCode(), token.body());
    }

    @Test
    void clientRequiringConsentCanCompleteItsAuthorization() throws Exception {
        var browser = browser();
        var start = get(browser, authorizationUrl(consentClient, REDIRECT_URI, "consent-flow", true));
        assertTrue(location(start).contains("/login"));
        var page = get(browser, base() + "/login");
        var login = submitLogin(browser, page.body(), PASSWORD_A);
        var consentPage = get(browser, location(login));
        assertEquals(200, consentPage.statusCode(), consentPage.body());
        var state = Pattern.compile("name=\"state\" value=\"([^\"]+)\"").matcher(consentPage.body());
        assertTrue(state.find(), consentPage.body());
        var approved = post(browser, base() + "/oauth2/authorize",
                Map.of("client_id", consentClient, "state", state.group(1), "scope", "profile"), null);
        String code = codeFromRedirect(approved, "consent-flow");
        assertEquals(200, exchange(browser, consentClient, code, VERIFIER).statusCode());
    }

    @Test
    void consentFromAnEarlierAppCannotBeApprovedAfterSwitchingAccounts() throws Exception {
        String oldClient = consentClient + "-old";
        publicClient(oldClient, appA, true);
        var browser = browser();
        get(browser, authorizationUrl(oldClient, REDIRECT_URI, "old-consent", true));
        var login = submitLogin(browser, get(browser, base() + "/login").body(), PASSWORD_A);
        var consentPage = get(browser, location(login));
        var state = Pattern.compile("name=\"state\" value=\"([^\"]+)\"").matcher(consentPage.body());
        assertTrue(state.find(), consentPage.body());

        String code = signInAndAuthorize(browser, clientB, PASSWORD_B, "new-app");
        assertEquals(200, exchange(browser, clientB, code, VERIFIER).statusCode());
        var staleConsent = post(browser, base() + "/oauth2/authorize",
                Map.of("client_id", oldClient, "state", state.group(1), "scope", "profile"), null);
        assertTrue(staleConsent.statusCode() >= 400, staleConsent.body());
    }

    @Test
    void validatedSameAppSessionCanBeReusedButPostCannotStartAuthorization() throws Exception {
        var browser = browser();
        signInAndAuthorize(browser, clientA, PASSWORD_A, "initial");
        var repeated = get(browser, authorizationUrl(clientA, REDIRECT_URI, "repeat", true));
        String code = codeFromRedirect(repeated, "repeat");
        assertEquals(200, exchange(browser, clientA, code, VERIFIER).statusCode());

        byte[] digest = MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII));
        var postAuthorization = post(browser, base() + "/oauth2/authorize", Map.of(
                "response_type", "code", "client_id", clientB, "redirect_uri", REDIRECT_URI,
                "scope", "profile", "state", "post-bypass",
                "code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(digest),
                "code_challenge_method", "S256"), null);
        assertEquals(405, postAuthorization.statusCode(), postAuthorization.body());
    }

    @Test
    void backendOnlyAndOidcScopesCannotStartUserAuthorization() throws Exception {
        var backendScope = get(browser(), authorizationUrl(clientA, REDIRECT_URI, "backend-scope", true)
                .replace("scope=profile", "scope=userinfo"));
        assertEquals(400, backendScope.statusCode(), backendScope.body());
        var oidcScope = get(browser(), authorizationUrl(clientA, REDIRECT_URI, "oidc-scope", true)
                .replace("scope=profile", "scope=openid"));
        assertTrue(oidcScope.statusCode() == 400 || oidcScope.statusCode() == 302);
        if (oidcScope.statusCode() == 302) {
            assertTrue(location(oidcScope).contains("error="), location(oidcScope));
        }
    }

    @Test
    void loginRequiresCsrfAndAValidatedAuthorizationTransaction() throws Exception {
        var directBrowser = browser();
        var directPage = get(directBrowser, base() + "/login");
        var directLogin = submitLogin(directBrowser, directPage.body(), PASSWORD_A);
        assertTrue(location(directLogin).contains("error"));

        var browser = browser();
        get(browser, authorizationUrl(clientA, REDIRECT_URI, "csrf", true));
        var withoutCsrf = post(browser, base() + "/login", Map.of("username", EMAIL, "password", PASSWORD_A), null);
        assertEquals(403, withoutCsrf.statusCode());
    }

    @Test
    void confidentialBackendCanObtainClientCredentialsToken() throws Exception {
        var response = post(browser(), base() + "/oauth2/token", Map.of("grant_type", "client_credentials", "scope", "userinfo"),
                basic(backendA, BACKEND_SECRET));
        assertEquals(200, response.statusCode(), response.body());
        String token = JsonMapper.builder().build().readTree(response.body()).path("access_token").asString();
        var jwt = decoder.decode(token);
        assertEquals(List.of("auth.vault"), jwt.getAudience());
        assertTrue(jwt.getClaimAsStringList("scope").contains("userinfo"));
        var invalidSecret = post(browser(), base() + "/oauth2/token", Map.of("grant_type", "client_credentials"),
                basic(backendA, "wrong-secret"));
        assertEquals(401, invalidSecret.statusCode());
        var publicClientRequest = post(browser(), base() + "/oauth2/token",
                Map.of("grant_type", "client_credentials", "client_id", clientA), null);
        assertTrue(publicClientRequest.statusCode() == 400 || publicClientRequest.statusCode() == 401);
    }

    @Test
    void opaqueTokenRegistrationsAreRejectedRatherThanBypassingAudienceClaims() throws Exception {
        String id = "opaque-backend-" + suffix;
        var client = RegisteredClient.withId(id).clientId(id).clientSecret(passwords.encode(BACKEND_SECRET))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).scope("userinfo")
                .tokenSettings(TokenSettings.builder().accessTokenFormat(OAuth2TokenFormat.REFERENCE).build()).build();
        clients.save(client);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id) VALUES (?, ?)", id, appA);
        var response = post(browser(), base() + "/oauth2/token", Map.of("grant_type", "client_credentials"), basic(id, BACKEND_SECRET));
        assertEquals(400, response.statusCode(), response.body());
        assertTrue(response.body().contains("unauthorized_client"), response.body());

        String publicId = "opaque-public-" + suffix;
        var publicClient = RegisteredClient.withId(publicId).clientId(publicId)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri(REDIRECT_URI)
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .tokenSettings(TokenSettings.builder().accessTokenFormat(OAuth2TokenFormat.REFERENCE).build())
                .scope("profile").build();
        clients.save(publicClient);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id) VALUES (?, ?)", publicId, appA);
        assertEquals(400, get(browser(), authorizationUrl(publicId, REDIRECT_URI, "opaque", true)).statusCode());
    }

    private void publicClient(String id, UUID app, boolean consent) {
        var client = RegisteredClient.withId(id).clientId(id).clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE).redirectUri(REDIRECT_URI)
                .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(consent).build())
                .scope("profile").scope("userinfo").scope("openid").build();
        clients.save(client);
        jdbc.update("INSERT INTO oauth2_client_app(registered_client_id, app_id) VALUES (?, ?)", id, app);
    }

    private String signInAndAuthorize(HttpClient browser, String client, String password, String state) throws Exception {
        var start = get(browser, authorizationUrl(client, REDIRECT_URI, state, true));
        assertEquals(302, start.statusCode(), start.body());
        assertTrue(location(start).contains("/login"), location(start));
        var page = get(browser, base() + "/login");
        assertEquals(200, page.statusCode(), page.body());
        var login = submitLogin(browser, page.body(), password);
        assertEquals(302, login.statusCode(), login.body());
        return codeFromRedirect(get(browser, location(login)), state);
    }

    private String codeFromRedirect(HttpResponse<String> response, String state) {
        assertEquals(302, response.statusCode(), response.body());
        String target = location(response);
        assertTrue(target.startsWith(REDIRECT_URI), target);
        var query = URI.create(target).getRawQuery();
        var params = java.util.Arrays.stream(query.split("&")).map(part -> part.split("=", 2))
                .collect(Collectors.toMap(pair -> URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                        pair -> URLDecoder.decode(pair.length > 1 ? pair[1] : "", StandardCharsets.UTF_8)));
        assertEquals(state, params.get("state"));
        assertNotNull(params.get("code"), target);
        return params.get("code");
    }

    private HttpResponse<String> exchange(HttpClient browser, String client, String code, String verifier) throws Exception {
        return post(browser, base() + "/oauth2/token", Map.of("grant_type", "authorization_code", "client_id", client,
                "code", code, "redirect_uri", REDIRECT_URI, "code_verifier", verifier), null);
    }

    private HttpResponse<String> submitLogin(HttpClient browser, String page, String password) throws Exception {
        var matcher = CSRF.matcher(page);
        assertTrue(matcher.find(), page);
        return post(browser, base() + "/login", Map.of("username", EMAIL, "password", password, "_csrf", matcher.group(1)), null);
    }

    private String authorizationUrl(String client, String redirect, String state, boolean pkce) throws Exception {
        String url = base() + "/oauth2/authorize?response_type=code&client_id=" + encode(client)
                + "&redirect_uri=" + encode(redirect) + "&scope=profile&state=" + encode(state);
        if (pkce) {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes(StandardCharsets.US_ASCII));
            url += "&code_challenge=" + Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
                    + "&code_challenge_method=S256";
        }
        return url;
    }

    private String base() {
        return "http://localhost:" + port;
    }

    private static HttpClient browser() {
        return HttpClient.newBuilder().cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    private static HttpResponse<String> get(HttpClient browser, String uri) throws Exception {
        return browser.send(HttpRequest.newBuilder(URI.create(uri)).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> post(HttpClient browser, String uri, Map<String, String> form, String basic) throws Exception {
        String data = form.entrySet().stream().map(entry -> encode(entry.getKey()) + "=" + encode(entry.getValue()))
                .collect(Collectors.joining("&"));
        var request = HttpRequest.newBuilder(URI.create(uri)).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(data));
        if (basic != null) {
            request.header("Authorization", "Basic " + basic);
        }
        return browser.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String basic(String client, String secret) {
        return Base64.getEncoder().encodeToString((client + ":" + secret).getBytes(StandardCharsets.UTF_8));
    }

    private static String location(HttpResponse<String> response) {
        return response.headers().firstValue("location").orElseThrow(() -> new AssertionError(response.body()));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
