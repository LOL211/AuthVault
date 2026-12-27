package org.kush.vaultyauth.config;

import org.kush.vaultyauth.database.repository.OAuthClientAppRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Set;
import java.util.UUID;

public class AppAccessTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {
    private final String apiAudience;
    private final OAuthClientAppRepository clientApps;
    private final UserRepository users;

    public AppAccessTokenCustomizer(String apiAudience, OAuthClientAppRepository clientApps, UserRepository users) {
        Assert.hasText(apiAudience, "AuthVault API audience must not be empty");
        this.apiAudience = apiAudience;
        this.clientApps = clientApps;
        this.users = users;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            return;
        }
        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())) {
            var client = context.getRegisteredClient();
            if (!(context.getPrincipal() instanceof OAuth2ClientAuthenticationToken principal)
                    || !principal.isAuthenticated() || principal.getRegisteredClient() == null
                    || !client.getId().equals(principal.getRegisteredClient().getId())
                    || principal.getClientAuthenticationMethod() == null
                    || ClientAuthenticationMethod.NONE.equals(principal.getClientAuthenticationMethod())
                    || client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE)
                    || !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)
                    || client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)) {
                throw invalidGrant();
            }
            if (context.getAuthorizedScopes().contains("user.read")) {
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
            }
            var app = clientApps.findByRegisteredClientId(client.getId())
                    .orElseThrow(AppAccessTokenCustomizer::invalidGrant);
            context.getClaims().subject(client.getClientId())
                    .claim("client_id", client.getClientId())
                    .claim("principal_type", "client")
                    .claim("app_id", app.appId().toString())
                    .audience(List.of(apiAudience));
            return;
        }

        boolean authorizationCode = AuthorizationGrantType.AUTHORIZATION_CODE.equals(context.getAuthorizationGrantType());
        boolean userRefresh = AuthorizationGrantType.REFRESH_TOKEN.equals(context.getAuthorizationGrantType())
                && context.getAuthorization() != null
                && AuthorizationGrantType.AUTHORIZATION_CODE.equals(context.getAuthorization().getAuthorizationGrantType());
        if ((!authorizationCode && !userRefresh) || context.getPrincipal() == null
                || !context.getPrincipal().isAuthenticated()) {
            throw invalidGrant();
        }
        var client = context.getRegisteredClient();
        if (!client.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.NONE))
                || client.getClientSecret() != null || !client.getClientSettings().isRequireProofKey()
                || !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                || client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)) {
            throw invalidGrant();
        }
        if (context.getAuthorizedScopes().contains("userinfo")) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_SCOPE);
        }

        UUID userId;
        try {
            userId = UUID.fromString(context.getPrincipal().getName());
        } catch (IllegalArgumentException | NullPointerException ex) {
            throw invalidGrant();
        }
        var clientApp = clientApps.findByRegisteredClientId(context.getRegisteredClient().getId())
                .orElseThrow(AppAccessTokenCustomizer::invalidGrant);
        var user = users.findByIdWithApp(userId).orElseThrow(AppAccessTokenCustomizer::invalidGrant);
        var app = user.getApp();
        if (!app.getId().equals(clientApp.appId()) || !StringUtils.hasText(app.getBackendAudience())
                || apiAudience.equals(app.getBackendAudience())) {
            throw invalidGrant();
        }
        context.getClaims().subject(userId.toString())
                .claim("client_id", client.getClientId())
                .claim("principal_type", "user")
                .claim("app_id", app.getId().toString())
                .audience(List.of(apiAudience, app.getBackendAudience()));
    }

    private static OAuth2AuthenticationException invalidGrant() {
        return new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }
}
