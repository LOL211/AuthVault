package org.kush.vaultyauth.database.repository;

import org.kush.vaultyauth.database.model.AuthApp;
import org.kush.vaultyauth.database.model.User;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends JpaRepository<User, UUID>
{
    @EntityGraph(attributePaths = "app")
    Optional<User> findByAppAndEmail(AuthApp app, String email);

    @Query("select u from User u join fetch u.app where u.id = :userId")
    Optional<User> findByIdWithApp(@Param("userId") UUID userId);

    @Query("select u from User u where u.id in :userIds and u.app.id = " +
            "(select c.app.id from Client c where c.clientId = :clientId)")
    List<User> findAllByIdsForClientApp(@Param("userIds") List<UUID> userIds,
                                        @Param("clientId") UUID clientId);
}
