package org.kush.vaultyauth.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.kush.vaultyauth.database.repository.OAuthClientAppRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.WebUtils;

import java.io.IOException;
import java.util.Set;
import java.util.UUID;

/** Binds browser login to Spring's pre-validated authorization request. */
final class AppAuthorizationContextFilter extends OncePerRequestFilter {
    private final RegisteredClientRepository clients;
    private final OAuthClientAppRepository clientApps;
    private final UserRepository users;
    private final HttpSessionSecurityContextRepository securityContexts = new HttpSessionSecurityContextRepository();

    AppAuthorizationContextFilter(RegisteredClientRepository clients, OAuthClientAppRepository clientApps,
                                  UserRepository users) {
        this.clients = clients;
        this.clientApps = clientApps;
        this.users = users;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!"/oauth2/authorize".equals(request.getServletPath())) {
            chain.doFilter(request, response);
            return;
        }
        Object validated = request.getAttribute(OAuth2AuthorizationCodeRequestAuthenticationToken.class.getName());
        if (!"GET".equals(request.getMethod())) {
            // Only Spring's consent submission may use POST; authorization starts must use GET.
            if (validated instanceof OAuth2AuthorizationCodeRequestAuthenticationToken) {
                response.setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            } else {
                chain.doFilter(request, response);
            }
            return;
        }
        if (!(validated instanceof OAuth2AuthorizationCodeRequestAuthenticationToken authorization) || !authorization.isValidated()) {
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        var client = clients.findByClientId(authorization.getClientId());
        var clientApp = client == null ? null : clientApps.findByRegisteredClientId(client.getId()).orElse(null);
        if (client == null || clientApp == null
                || !client.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.NONE))
                || client.getClientSecret() != null || !client.getClientSettings().isRequireProofKey()
                || !OAuth2TokenFormat.SELF_CONTAINED.equals(client.getTokenSettings().getAccessTokenFormat())
                || !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                || client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)
                || authorization.getScopes().contains("userinfo")
                || authorization.getScopes().contains("openid")
                || !client.getRedirectUris().contains(authorization.getRedirectUri())) {
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }

        var session = request.getSession(true);
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String authenticatedUser = authenticatedUserInApp(authentication, clientApp.appId());
        PendingAuthorization pending;
        boolean clearAuthentication = false;
        boolean completing = false;
        synchronized (WebUtils.getSessionMutex(session)) {
            pending = (PendingAuthorization) session.getAttribute(PendingAuthorization.SESSION_ATTRIBUTE);
            if (pending != null && !pending.matches(clientApp.appId(), client.getClientId(), request)) {
                response.setStatus(HttpServletResponse.SC_CONFLICT);
                return;
            }
            if (pending != null && pending.authorizationInProgress) {
                response.setStatus(HttpServletResponse.SC_CONFLICT);
                return;
            }
            if (authenticatedUser != null && (pending == null || authenticatedUser.equals(pending.authenticatedUserId))) {
                if (pending != null) {
                    pending.authorizationInProgress = true;
                    completing = true;
                }
            } else {
                clearAuthentication = authentication != null && authentication.isAuthenticated()
                        && !(authentication instanceof AnonymousAuthenticationToken);
                if (pending == null) {
                    pending = new PendingAuthorization(clientApp.appId(), client.getClientId(), request);
                    session.setAttribute(PendingAuthorization.SESSION_ATTRIBUTE, pending);
                }
            }
        }
        if (clearAuthentication) {
            var emptyContext = SecurityContextHolder.createEmptyContext();
            SecurityContextHolder.setContext(emptyContext);
            securityContexts.saveContext(emptyContext, request, response);
        }
        try {
            chain.doFilter(request, response);
        } finally {
            if (completing) {
                synchronized (WebUtils.getSessionMutex(session)) {
                    if (session.getAttribute(PendingAuthorization.SESSION_ATTRIBUTE) == pending) {
                        session.removeAttribute(PendingAuthorization.SESSION_ATTRIBUTE);
                    }
                }
            }
        }
    }

    private String authenticatedUserInApp(Authentication authentication, UUID appId) {
        if (authentication == null || !authentication.isAuthenticated() || authentication instanceof AnonymousAuthenticationToken) {
            return null;
        }
        try {
            UUID userId = UUID.fromString(authentication.getName());
            return users.findByIdWithApp(userId).filter(user -> user.getApp().getId().equals(appId))
                    .map(user -> user.getId().toString()).orElse(null);
        } catch (IllegalArgumentException | NullPointerException ex) {
            return null;
        }
    }
}
