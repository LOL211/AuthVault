package org.kush.vaultyauth.config;

import jakarta.servlet.http.HttpServletRequest;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;

/** A single validated authorization transaction awaiting browser login. */
final class PendingAuthorization implements Serializable {
    static final String SESSION_ATTRIBUTE = PendingAuthorization.class.getName();

    final UUID appId;
    final String clientId;
    final Map<String, List<String>> parameters;
    boolean loginInProgress;
    boolean authorizationInProgress;
    String authenticatedUserId;

    PendingAuthorization(UUID appId, String clientId, HttpServletRequest request) {
        this.appId = appId;
        this.clientId = clientId;
        this.parameters = parameters(request);
    }

    boolean matches(UUID requestedApp, String requestedClient, HttpServletRequest request) {
        return appId.equals(requestedApp) && clientId.equals(requestedClient) && parameters.equals(parameters(request));
    }

    private static Map<String, List<String>> parameters(HttpServletRequest request) {
        Map<String, List<String>> result = new TreeMap<>();
        request.getParameterMap().forEach((name, values) -> {
            // Spring's request cache may add this parameter when replaying the saved request.
            if (!"continue".equals(name)) {
                result.put(name, new ArrayList<>(Arrays.asList(values)));
            }
        });
        return result;
    }
}
