package org.kush.vaultyauth.config;

import org.kush.vaultyauth.database.repository.OAuthClientAppRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

import java.util.Set;
import java.util.UUID;

@Component
public class ApiAuthorization {
    private final RegisteredClientRepository clients;
    private final OAuthClientAppRepository clientApps;
    private final UserRepository users;

    public ApiAuthorization(RegisteredClientRepository clients, OAuthClientAppRepository clientApps, UserRepository users) {
        this.clients = clients;
        this.clientApps = clientApps;
        this.users = users;
    }

    public boolean canReadOwnProfile(Authentication authentication) {
        var caller = caller(authentication, "user", "user.read");
        if (caller == null || !caller.client().getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.NONE))
                || caller.client().getClientSecret() != null || !caller.client().getClientSettings().isRequireProofKey()
                || !caller.client().getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                || caller.client().getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)
                || hasScope(authentication, "userinfo")) {
            return false;
        }
        try {
            return users.existsByIdAndAppId(UUID.fromString(caller.subject()), caller.appId());
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    public boolean canLookupUsers(Authentication authentication) {
        var caller = caller(authentication, "client", "userinfo");
        return caller != null && caller.subject().equals(caller.client().getClientId())
                && !caller.client().getClientAuthenticationMethods().isEmpty()
                && !caller.client().getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE)
                && caller.client().getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)
                && !caller.client().getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                && !hasScope(authentication, "user.read");
    }

    private Caller caller(Authentication authentication, String principalType, String requiredScope) {
        if (!(authentication instanceof JwtAuthenticationToken token) || !token.isAuthenticated()
                || !hasScope(authentication, requiredScope)) {
            return null;
        }
        var claims = token.getToken().getClaims();
        if (!principalType.equals(claims.get("principal_type"))
                || !(claims.get("client_id") instanceof String clientId)
                || !(claims.get("app_id") instanceof String appId)
                || !(claims.get("sub") instanceof String subject)
                || clientId.isBlank() || subject.isBlank()) {
            return null;
        }
        UUID appUuid;
        try {
            appUuid = UUID.fromString(appId);
        } catch (IllegalArgumentException ex) {
            return null;
        }
        RegisteredClient client = clients.findByClientId(clientId);
        if (client == null || !client.getScopes().contains(requiredScope)) {
            return null;
        }
        var clientApp = clientApps.findByRegisteredClientId(client.getId()).orElse(null);
        if (clientApp == null || !clientApp.appId().equals(appUuid)) {
            return null;
        }
        return new Caller(client, appUuid, subject);
    }

    private boolean hasScope(Authentication authentication, String scope) {
        return authentication.getAuthorities().stream()
                .anyMatch(authority -> ("SCOPE_" + scope).equals(authority.getAuthority()));
    }

    private record Caller(RegisteredClient client, UUID appId, String subject) {
    }
}
