package org.kush.vaultyauth.controller.token;

import io.micrometer.common.util.StringUtils;
import lombok.RequiredArgsConstructor;
import org.kush.vaultyauth.config.TokenPolicy;
import org.kush.vaultyauth.controller.dto.OAuthTokenResponse;
import org.kush.vaultyauth.controller.exception.OAuth2Errors;
import org.kush.vaultyauth.controller.exception.OAuthException;
import org.kush.vaultyauth.database.model.Client;
import org.kush.vaultyauth.database.model.User;
import org.kush.vaultyauth.database.repository.ClientRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class LoginService
{
    private final JwtEncoder jwtEncoder;
    private final UserRepository userRepository;
    @Value("${spring.application.name}")
    private String appName;
    private final static long expiryInSeconds = 600;
    private final PasswordEncoder passwordEncoder;
    private final ClientRepository clientRepository;

    public String generateToken(User user, String password, Client client) {

        if (!user.getApp().getId().equals(client.getApp().getId()) || !passwordEncoder.matches(password, user.getPassword()))
        {
            throw new RuntimeException("Invalid password");
        }

        JwtClaimsSet claims = buildToken(user.getId().toString(), TokenPolicy.USER,
                TokenPolicy.userScopes(client.getUserScopes()), client.getClientId());

        return jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
    }

    public OAuthTokenResponse generateToken(Map<String, String> inputMap, String authorizationHeader, String clientId) throws OAuthException {
        String authType = inputMap.getOrDefault("grant_type", null);

        if (authType == null)
        {
           throw new OAuthException(OAuth2Errors.invalid_request);
        }

        var claims = switch (authType) {
            case "client_credentials" -> clientCredentialFlow(authorizationHeader);
            case "password" -> passwordFLow(inputMap, clientId);
            default -> throw  new OAuthException(OAuth2Errors.unsupported_grant_type);
        };

        return new OAuthTokenResponse(jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue(), "Bearer", expiryInSeconds);
    }

    private JwtClaimsSet clientCredentialFlow(String authorizationHeader) throws OAuthException {

        if (StringUtils.isBlank(authorizationHeader))
            throw new OAuthException(OAuth2Errors.invalid_request);

        String base64String = authorizationHeader.replace("Basic ", "");
        String decoded = new String(Base64.getDecoder().decode(base64String));

        String clientId = decoded.split(":")[0];
        String clientSecret = decoded.split(":")[1];

        Client client = clientRepository.findById(UUID.fromString(clientId))
                .orElseThrow(() -> new OAuthException(OAuth2Errors.invalid_client));

        if (!passwordEncoder.matches(clientSecret, client.getClientSecret()))
        {
            throw new OAuthException(OAuth2Errors.invalid_client);
        }
        return buildToken(clientId, TokenPolicy.CLIENT, client.getClientScopes(), client.getClientId());
    }

    private JwtClaimsSet passwordFLow(Map<String, String> inputMap, String clientId) throws OAuthException {
        var userName = inputMap.getOrDefault("username", null);
        var password = inputMap.getOrDefault("password", null);

        if (userName == null || password == null || StringUtils.isBlank(clientId))
            throw new OAuthException(OAuth2Errors.invalid_request);

        UUID clientUuid;
        try {
            clientUuid = UUID.fromString(clientId);
        } catch (IllegalArgumentException ex) {
            throw new OAuthException(OAuth2Errors.invalid_request);
        }

        Client client = clientRepository.findById(clientUuid)
                .orElseThrow(() -> new OAuthException(OAuth2Errors.invalid_client));

        User user = userRepository.findByAppAndEmail(client.getApp(), userName)
                .orElseThrow(() -> new OAuthException(OAuth2Errors.invalid_client));

        if (!passwordEncoder.matches(password, user.getPassword()))
        {
            throw new OAuthException(OAuth2Errors.invalid_client);
        }

        return buildToken(String.valueOf(user.getId()), TokenPolicy.USER, TokenPolicy.userScopes(client.getUserScopes()), client.getClientId());
    }

    private JwtClaimsSet buildToken(String subject, String principalType, Set<String> scopes, UUID clientId) {
        var now = Instant.now();
        return JwtClaimsSet.builder()
                .issuer(appName)
                .subject(subject)
                .claim(TokenPolicy.PRINCIPAL_TYPE_CLAIM, principalType)
                .claim("client_id", clientId.toString())
                .claim("scope", scopes)
                .issuedAt(now)
                .expiresAt(now.plusSeconds(expiryInSeconds))
                .build();
    }
}
