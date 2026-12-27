package org.kush.vaultyauth.config;

import lombok.Getter;
import org.kush.vaultyauth.database.model.ClientDto;
import org.springframework.security.authentication.AbstractAuthenticationToken;

import javax.security.auth.Subject;
import java.util.Collections;

public class ClientIdToken extends AbstractAuthenticationToken
{
    @Getter
    private final ClientDto clientDto;

    public ClientIdToken(ClientDto client)
    {
        super(Collections.emptyList());
        this.clientDto = client;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials()
    {
        return clientDto.clientId();
    }

    @Override
    public Object getPrincipal()
    {
        return clientDto.clientId();
    }

    @Override
    public boolean implies(Subject subject)
    {
        return super.implies(subject);
    }
}
