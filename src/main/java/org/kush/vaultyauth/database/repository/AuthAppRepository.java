package org.kush.vaultyauth.database.repository;

import org.kush.vaultyauth.database.model.AuthApp;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface AuthAppRepository extends JpaRepository<AuthApp, UUID> {
}
