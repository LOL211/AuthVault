package org.kush.vaultyauth.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.DispatcherType;
import org.kush.vaultyauth.database.repository.OAuthClientAppRepository;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.servlet.ServletListenerRegistrationBean;
import org.springframework.boot.sql.init.dependency.DependsOnDatabaseInitialization;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.*;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2RefreshTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.preauth.AbstractPreAuthenticatedProcessingFilter;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.util.Assert;
import org.springframework.web.util.HttpSessionMutexListener;

import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

@Configuration
@EnableMethodSecurity
public class AuthConfig {
    @Bean
    @Order(0)
    SecurityFilterChain authorizationServerSecurity(HttpSecurity http, RegisteredClientRepository clients,
                                                     OAuth2AuthorizationService authorizations,
                                                     OAuthClientAppRepository clientApps, UserRepository users,
                                                     @Value("${authvault.api-audience}") String audience,
                                                     HttpSessionRequestCache browserRequestCache) throws Exception {
        var introspectionProvider = new AppTokenIntrospectionProvider(clients, authorizations, clientApps, users, audience);
        http.securityMatcher("/oauth2/jwks", "/oauth2/introspect", "/oauth2/authorize", "/oauth2/token")
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/oauth2/jwks").permitAll()
                        .requestMatchers(HttpMethod.POST, "/oauth2/introspect").authenticated()
                        .requestMatchers(HttpMethod.POST, "/oauth2/token").authenticated()
                        .requestMatchers("/oauth2/authorize").authenticated()
                        .anyRequest().denyAll())
                .requestCache(cache -> cache.requestCache(browserRequestCache))
                .exceptionHandling(errors -> errors.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint("/login"),
                        request -> "GET".equals(request.getMethod()) && "/oauth2/authorize".equals(request.getServletPath())))
                .addFilterAfter(new AppAuthorizationContextFilter(clients, clientApps, users),
                        AbstractPreAuthenticatedProcessingFilter.class)
                .oauth2AuthorizationServer(server -> server
                        .tokenIntrospectionEndpoint(introspection -> introspection.authenticationProviders(providers -> {
                            providers.removeIf(OAuth2TokenIntrospectionAuthenticationProvider.class::isInstance);
                            providers.add(introspectionProvider);
                        }))
                        .tokenEndpoint(token -> token.authenticationProviders(providers -> providers.forEach(provider -> {
                            if (provider instanceof OAuth2ClientCredentialsAuthenticationProvider clientCredentials) {
                                clientCredentials.setAuthenticationValidator(OAuth2ClientCredentialsAuthenticationValidator
                                        .DEFAULT_SCOPE_VALIDATOR.andThen(context -> {
                                            if (!OAuth2TokenFormat.SELF_CONTAINED.equals(context.getRegisteredClient()
                                                    .getTokenSettings().getAccessTokenFormat())) {
                                                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
                                            }
                                        }));
                            }
                        }))));
        return http.build();
    }

    @Bean
    @Order(1)
    SecurityFilterChain apiSecurity(HttpSecurity http, JwtDecoder apiJwtDecoder) throws Exception {
        http.securityMatcher("/api/**")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, "/api/public").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/register").permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/user").hasAuthority("SCOPE_userinfo")
                        .anyRequest().denyAll())
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .jwt(jwt -> jwt.decoder(apiJwtDecoder)));
        return http.build();
    }

    @Bean
    @Order(2)
    SecurityFilterChain loginSecurity(HttpSecurity http, UserRepository users, PasswordEncoder passwords,
                                     HttpSessionRequestCache browserRequestCache) throws Exception {
        http.securityMatcher("/login")
                .authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
                .requestCache(cache -> cache.requestCache(browserRequestCache))
                .authenticationProvider(new AppLoginAuthenticationProvider(users, passwords))
                .formLogin(form -> form.authenticationDetailsSource(AppLoginAuthenticationProvider.sessionDetails()).permitAll());
        return http.build();
    }

    @Bean
    HttpSessionRequestCache browserRequestCache() {
        var cache = new HttpSessionRequestCache();
        cache.setRequestMatcher(request -> "GET".equals(request.getMethod())
                && "/oauth2/authorize".equals(request.getServletPath()));
        cache.setMatchingRequestParameterName(null);
        return cache;
    }

    @Bean
    ServletListenerRegistrationBean<HttpSessionMutexListener> sessionMutexListener() {
        return new ServletListenerRegistrationBean<>(new HttpSessionMutexListener());
    }

    @Bean
    @Order(3)
    SecurityFilterChain fallbackSecurity(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authorize -> authorize
                .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                .anyRequest().denyAll());
        return http.build();
    }

    @Bean
    RegisteredClientRepository registeredClientRepository(JdbcOperations jdbcOperations) {
        return new JdbcRegisteredClientRepository(jdbcOperations);
    }

    @Bean
    @DependsOnDatabaseInitialization
    OAuth2AuthorizationService authorizationService(JdbcOperations jdbcOperations,
                                                    RegisteredClientRepository registeredClients) {
        return new JdbcOAuth2AuthorizationService(jdbcOperations, registeredClients);
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations jdbcOperations,
                                                                  RegisteredClientRepository registeredClients) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcOperations, registeredClients);
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings(@Value("${authvault.issuer}") String issuer) {
        return AuthorizationServerSettings.builder().issuer(issuer).build();
    }

    @Bean
    JWKSource<SecurityContext> jwkSource(@Value("${jwt.public.key}") RSAPublicKey publicKey,
                                        @Value("${jwt.private.key}") RSAPrivateKey privateKey) throws JOSEException {
        if (!publicKey.getModulus().equals(privateKey.getModulus())) {
            throw new IllegalStateException("RSA public and private keys do not match");
        }
        RSAKey publicJwk = new RSAKey.Builder(publicKey).build();
        RSAKey signingJwk = new RSAKey.Builder(publicKey).privateKey(privateKey)
                .keyID(publicJwk.computeThumbprint().toString()).build();
        return new ImmutableJWKSet<>(new JWKSet(signingJwk));
    }

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> accessTokenCustomizer(@Value("${authvault.api-audience}") String audience,
                                                                   OAuthClientAppRepository clientApps,
                                                                   UserRepository users) {
        return new AppAccessTokenCustomizer(audience, clientApps, users);
    }

    @Bean
    OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator(JWKSource<SecurityContext> jwkSource,
                                                               OAuth2TokenCustomizer<JwtEncodingContext> customizer) {
        var jwtGenerator = new JwtGenerator(new NimbusJwtEncoder(jwkSource));
        jwtGenerator.setJwtCustomizer(customizer);
        // Do not issue opaque access tokens: the app and audience checks are JWT claims.
        return new DelegatingOAuth2TokenGenerator(jwtGenerator, new OAuth2RefreshTokenGenerator());
    }

    @Bean
    JwtDecoder apiJwtDecoder(@Value("${jwt.public.key}") RSAPublicKey publicKey,
                             @Value("${authvault.issuer}") String issuer,
                             @Value("${authvault.api-audience}") String audience) {
        Assert.hasText(audience, "AuthVault API audience must not be empty");
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withPublicKey(publicKey)
                .signatureAlgorithm(SignatureAlgorithm.RS256).build();
        OAuth2TokenValidator<Jwt> requiredClaims = jwt -> {
            if (jwt.getExpiresAt() != null && jwt.getAudience() != null && jwt.getAudience().contains(audience)) {
                return OAuth2TokenValidatorResult.success();
            }
            return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Missing required expiry or audience", null));
        };
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(issuer), requiredClaims));
        return decoder;
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
