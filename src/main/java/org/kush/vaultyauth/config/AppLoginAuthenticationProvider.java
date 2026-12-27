package org.kush.vaultyauth.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.kush.vaultyauth.database.repository.UserRepository;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.AuthenticationDetailsSource;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.util.WebUtils;

import java.util.List;

final class AppLoginAuthenticationProvider implements AuthenticationProvider {
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final String dummyPassword;

    AppLoginAuthenticationProvider(UserRepository users, PasswordEncoder passwords) {
        this.users = users;
        this.passwords = passwords;
        this.dummyPassword = passwords.encode("invalid-user-placeholder");
    }

    static AuthenticationDetailsSource<HttpServletRequest, HttpSession> sessionDetails() {
        return request -> request.getSession(false);
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        if (!(authentication.getDetails() instanceof HttpSession session)) {
            throw invalidCredentials();
        }
        PendingAuthorization pending;
        synchronized (WebUtils.getSessionMutex(session)) {
            pending = (PendingAuthorization) session.getAttribute(PendingAuthorization.SESSION_ATTRIBUTE);
            if (pending == null || pending.loginInProgress || pending.authenticatedUserId != null) {
                throw invalidCredentials();
            }
            pending.loginInProgress = true;
        }

        boolean success = false;
        try {
            var user = users.findByAppIdAndEmail(pending.appId, authentication.getName()).orElse(null);
            String suppliedPassword = authentication.getCredentials() == null ? "" : authentication.getCredentials().toString();
            boolean matches = passwords.matches(suppliedPassword, user == null ? dummyPassword : user.getPassword());
            if (user == null || !matches) {
                throw invalidCredentials();
            }
            synchronized (WebUtils.getSessionMutex(session)) {
                if (session.getAttribute(PendingAuthorization.SESSION_ATTRIBUTE) != pending) {
                    throw invalidCredentials();
                }
                pending.authenticatedUserId = user.getId().toString();
            }
            success = true;
            var result = UsernamePasswordAuthenticationToken.authenticated(user.getId().toString(), null, List.of());
            // ProviderManager otherwise copies the request's HttpSession into the persisted principal.
            result.setDetails("app-bound-login");
            return result;
        } finally {
            if (!success) {
                synchronized (WebUtils.getSessionMutex(session)) {
                    pending.loginInProgress = false;
                }
            }
        }
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
    }

    private static BadCredentialsException invalidCredentials() {
        return new BadCredentialsException("Invalid credentials or authorization transaction");
    }
}
