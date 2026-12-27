package org.kush.vaultyauth.controller.register;

import lombok.RequiredArgsConstructor;
import org.kush.vaultyauth.controller.dto.UserRegisterRequest;
import org.kush.vaultyauth.database.model.AuthApp;
import org.kush.vaultyauth.database.model.User;
import org.kush.vaultyauth.database.repository.AuthAppRepository;
import org.kush.vaultyauth.database.repository.OAuthClientAppRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import org.springframework.web.server.ResponseStatusException;

import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class RegisterService {
    private final UserRepository userRepository;
    private final AuthAppRepository appRepository;
    private final OAuthClientAppRepository clientAppRepository;
    private final RegisteredClientRepository registeredClientRepository;
    private final PasswordEncoder passwordEncoder;

    @Transactional
    public UUID register(UserRegisterRequest request, String clientId) {
        if (!StringUtils.hasText(clientId)) {
            throw invalidClient();
        }
        RegisteredClient client = registeredClientRepository.findByClientId(clientId);
        if (client == null
                || !client.getClientAuthenticationMethods().equals(Set.of(ClientAuthenticationMethod.NONE))
                || client.getClientSecret() != null
                || !client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                || client.getAuthorizationGrantTypes().contains(AuthorizationGrantType.CLIENT_CREDENTIALS)
                || !client.getClientSettings().isRequireProofKey()) {
            throw invalidClient();
        }
        var clientApp = clientAppRepository.findByRegisteredClientId(client.getId())
                .filter(OAuthClientAppRepository.ClientApp::registrationAllowed)
                .orElseThrow(RegisterService::invalidClient);
        AuthApp app = appRepository.findById(clientApp.appId()).orElseThrow(RegisterService::invalidClient);
        if (userRepository.findByAppAndEmail(app, request.email()).isPresent()
                || userRepository.existsByAppAndUsername(app, request.username())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Email or username already exists");
        }
        User user = User.builder().username(request.username()).email(request.email())
                .password(passwordEncoder.encode(request.password())).app(app).build();
        try {
            return userRepository.saveAndFlush(user).getId();
        } catch (DataIntegrityViolationException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Unable to create user", ex);
        }
    }

    private static ResponseStatusException invalidClient() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid registration client");
    }
}
