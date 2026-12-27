package org.kush.vaultyauth.database.repository;

import org.kush.vaultyauth.database.model.Client;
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
    @EntityGraph(attributePaths = "client")
    Optional<User> findByClientAndEmail(Client client, String email);

    List<User> findByClientClientIdAndIdIn(UUID clientId, Collection<UUID> userIds);

    @Query("select u from User u join fetch u.client where u.id = :userId")
    Optional<User> findByIdWithClient(@Param("userId") UUID userId);
}
