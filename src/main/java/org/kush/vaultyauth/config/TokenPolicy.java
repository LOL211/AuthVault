package org.kush.vaultyauth.config;

import java.util.Set;
import java.util.stream.Collectors;

public final class TokenPolicy {
    public static final String PRINCIPAL_TYPE_CLAIM = "principal_type";
    public static final String USER = "user";
    public static final String CLIENT = "client";

    // This server's user lookup permission is reserved for backend clients.
    private static final Set<String> BACKEND_ONLY_SCOPES = Set.of("userinfo");

    private TokenPolicy() {
    }

    public static Set<String> userScopes(Set<String> configuredScopes) {
        return configuredScopes.stream().filter(scope -> !BACKEND_ONLY_SCOPES.contains(scope))
                .collect(Collectors.toUnmodifiableSet());
    }

    public static Set<String> issuedScopes(Set<String> allowedScopes, Set<String> tokenScopes) {
        return allowedScopes.stream().filter(tokenScopes::contains).collect(Collectors.toUnmodifiableSet());
    }
}
