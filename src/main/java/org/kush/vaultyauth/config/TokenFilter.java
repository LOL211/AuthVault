package org.kush.vaultyauth.config;

import io.micrometer.common.util.StringUtils;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.kush.vaultyauth.database.model.Client;
import org.kush.vaultyauth.database.model.ClientGrantType;
import org.kush.vaultyauth.database.model.User;
import org.kush.vaultyauth.database.repository.ClientRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

@RequiredArgsConstructor
public class TokenFilter extends OncePerRequestFilter
{
    private final UserRepository userRepository;
    private final RSAPublicKey publicKey;
    private final ClientRepository clientRepository;

    @Override
    public void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException
    {
        String token = request.getHeader("Authorization");

        if (StringUtils.isBlank(token) || !token.startsWith("Bearer ") || token.length() == 7) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Bearer token is missing");
            return;
        }
        NimbusJwtDecoder jwtDecoder = NimbusJwtDecoder.withPublicKey(publicKey).build();

        Jwt decodedToken;
        try {
            decodedToken = jwtDecoder.decode(token.substring(7));
        } catch (JwtException ex) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Failed to decode token");
            return;
        }

        if (decodedToken == null || decodedToken.getExpiresAt() == null) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Failed to decode token");
            return;
        }

        if (Instant.now().isAfter(decodedToken.getExpiresAt()))
        {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Token expired");
            return;
        }

        String principalType = decodedToken.getClaimAsString(TokenPolicy.PRINCIPAL_TYPE_CLAIM);
        List<String> tokenScopes = decodedToken.getClaimAsStringList("scope");
        if (tokenScopes == null) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Token scopes are missing");
            return;
        }

        UUID subject;
        UUID clientId;
        try {
            subject = UUID.fromString(decodedToken.getSubject());
            clientId = UUID.fromString(request.getHeader("client_id"));
        } catch (IllegalArgumentException | NullPointerException ex) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Invalid token principal");
            return;
        }
        Set<String> issuedScopes = Set.copyOf(tokenScopes);
        Client client = clientRepository.findById(clientId).orElse(null);
        List<String> audiences = decodedToken.getAudience();
        if (client == null || audiences == null || !audiences.contains(client.getApp().getAudience())) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Invalid token audience or client");
            return;
        }

        if (TokenPolicy.USER.equals(principalType) && client.getGrantType() == ClientGrantType.PASSWORD) {
            User user = userRepository.findByIdWithApp(subject).orElse(null);
            if (user != null && user.getApp().getId().equals(client.getApp().getId())) {
                Set<String> scopes = TokenPolicy.issuedScopes(TokenPolicy.userScopes(client.getUserScopes()), issuedScopes);
                SecurityContextHolder.getContext().setAuthentication(new UserToken(user.getId(), scopes));
                filterChain.doFilter(request, response);
                return;
            }
        }
        else if (TokenPolicy.CLIENT.equals(principalType) && client.getGrantType() == ClientGrantType.CLIENT_CREDENTIALS) {
            if (subject.equals(client.getClientId())) {
                Set<String> scopes = TokenPolicy.issuedScopes(client.getClientScopes(), issuedScopes);
                SecurityContextHolder.getContext().setAuthentication(new ClientToken(client.getClientId(), scopes));
                filterChain.doFilter(request, response);
                return;
            }
        }

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.getWriter().write("Invalid token principal");

    }

}
