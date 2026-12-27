package org.kush.vaultyauth.database.repository;

import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
@RequiredArgsConstructor
public class OAuthClientAppRepository {
    private final JdbcOperations jdbcOperations;

    public Optional<ClientApp> findByRegisteredClientId(String registeredClientId) {
        return jdbcOperations.query(
                "SELECT app_id, registration_allowed, introspection_allowed FROM oauth2_client_app WHERE registered_client_id = ?",
                (resultSet, rowNumber) -> new ClientApp(
                        resultSet.getObject("app_id", UUID.class), resultSet.getBoolean("registration_allowed"),
                        resultSet.getBoolean("introspection_allowed")),
                registeredClientId).stream().findFirst();
    }

    public record ClientApp(UUID appId, boolean registrationAllowed, boolean introspectionAllowed) {
    }
}
