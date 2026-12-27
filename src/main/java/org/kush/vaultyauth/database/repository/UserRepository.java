package org.kush.vaultyauth.database.repository;

import org.kush.vaultyauth.database.model.AuthApp;
import org.kush.vaultyauth.database.model.User;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends JpaRepository<User, UUID>
{
    @EntityGraph(attributePaths = "app")
    Optional<User> findByAppAndEmail(AuthApp app, String email);

    boolean existsByAppAndUsername(AuthApp app, String username);

    List<User> findByAppIdAndIdIn(UUID appId, Collection<UUID> userIds);

    Optional<User> findByIdAndAppId(UUID userId, UUID appId);

    boolean existsByIdAndAppId(UUID userId, UUID appId);

    @Query("select u from User u join fetch u.app where u.id = :userId")
    Optional<User> findByIdWithApp(@Param("userId") UUID userId);
}
