package org.kush.vaultyauth.config;

import org.kush.vaultyauth.database.repository.OAuthClientAppRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.util.StringUtils;

import java.util.Collection;
import java.util.UUID;

public class AppTokenIntrospectionProvider implements AuthenticationProvider {
    private final OAuth2TokenIntrospectionAuthenticationProvider delegate;
    private final OAuth2AuthorizationService authorizations;
    private final OAuthClientAppRepository clientApps;
    private final UserRepository users;
    private final String apiAudience;

    public AppTokenIntrospectionProvider(RegisteredClientRepository clients, OAuth2AuthorizationService authorizations,
                                         OAuthClientAppRepository clientApps, UserRepository users, String apiAudience) {
        this.delegate = new OAuth2TokenIntrospectionAuthenticationProvider(clients, authorizations);
        this.authorizations = authorizations;
        this.clientApps = clientApps;
        this.users = users;
        this.apiAudience = apiAudience;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        var request = (OAuth2TokenIntrospectionAuthenticationToken) authentication;
        if (!(request.getPrincipal() instanceof OAuth2ClientAuthenticationToken client)
                || !client.isAuthenticated() || client.getRegisteredClient() == null
                || client.getClientAuthenticationMethod() == null
                || ClientAuthenticationMethod.NONE.equals(client.getClientAuthenticationMethod())) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
        }

        var result = (OAuth2TokenIntrospectionAuthenticationToken) delegate.authenticate(authentication);
        var claims = result.getTokenClaims();
        if (claims == null || !claims.isActive()) {
            return result;
        }

        var registeredClient = client.getRegisteredClient();
        var resourceApp = clientApps.findByRegisteredClientId(registeredClient.getId()).orElse(null);
        var authorization = authorizations.findByToken(request.getToken(), OAuth2TokenType.ACCESS_TOKEN);
        if (resourceApp == null || !resourceApp.introspectionAllowed()
                || !registeredClient.getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)
                || authorization == null
                || !AuthorizationGrantType.AUTHORIZATION_CODE.equals(authorization.getAuthorizationGrantType())) {
            return inactive(request, client);
        }

        var issuingApp = clientApps.findByRegisteredClientId(authorization.getRegisteredClientId()).orElse(null);
        UUID userId;
        try {
            userId = UUID.fromString(claims.getSubject());
        } catch (IllegalArgumentException | NullPointerException ex) {
            return inactive(request, client);
        }
        var user = users.findByIdWithApp(userId).orElse(null);
        if (issuingApp == null || user == null || !user.getId().toString().equals(authorization.getPrincipalName())
                || !resourceApp.appId().equals(issuingApp.appId())
                || !resourceApp.appId().equals(user.getApp().getId())
                || !resourceApp.appId().toString().equals(claims.getClaims().get("app_id"))) {
            return inactive(request, client);
        }
        String backendAudience = user.getApp().getBackendAudience();
        Object audiences = claims.getClaims().get("aud");
        if (!StringUtils.hasText(backendAudience) || apiAudience.equals(backendAudience)
                || !(audiences instanceof Collection<?> values) || !values.contains(backendAudience)) {
            return inactive(request, client);
        }
        return result;
    }

    private static OAuth2TokenIntrospectionAuthenticationToken inactive(
            OAuth2TokenIntrospectionAuthenticationToken request, OAuth2ClientAuthenticationToken client) {
        return new OAuth2TokenIntrospectionAuthenticationToken(request.getToken(), client,
                OAuth2TokenIntrospection.builder().build());
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return OAuth2TokenIntrospectionAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
