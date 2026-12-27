package org.kush.vaultyauth.config;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

public class ClientToken extends AbstractAuthenticationToken {
    private final UUID clientId;

    public ClientToken(UUID clientId, Set<String> scopes) {
        super(scopes.stream().map(SimpleGrantedAuthority::new).collect(Collectors.toSet()));
        this.clientId = clientId;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public Object getPrincipal() {
        return clientId;
    }
}
