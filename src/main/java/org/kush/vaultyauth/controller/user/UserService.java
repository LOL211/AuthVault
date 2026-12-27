package org.kush.vaultyauth.controller.user;

import lombok.RequiredArgsConstructor;
import org.kush.vaultyauth.database.model.User;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.kush.vaultyauth.database.repository.OAuthClientAppRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final RegisteredClientRepository registeredClients;
    private final OAuthClientAppRepository clientApps;

    public Map<UUID, String> getUsersForClient(String clientId, List<UUID> userIds)
    {
        if (!StringUtils.hasText(clientId)) {
            throw new AccessDeniedException("Invalid backend client");
        }
        var client = registeredClients.findByClientId(clientId);
        if (client == null || !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)
                || client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                || client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE)) {
            throw new AccessDeniedException("Invalid backend client");
        }
        UUID appId = clientApps.findByRegisteredClientId(client.getId())
                .orElseThrow(() -> new AccessDeniedException("Invalid backend client")).appId();
        Map<UUID, String> resultMap = new HashMap<>();
        userRepository.findByAppIdAndIdIn(appId, userIds).forEach(user -> {
            resultMap.put(user.getId(), user.getUsername());
        });

        return resultMap;
    }

    public User getUser(UUID userId)
    {
        return userRepository.findById(userId).orElse(null);
    }
}
