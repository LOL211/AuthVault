package org.kush.vaultyauth.database.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.util.UUID;

@Entity
@Table(name = "auth_app")
@Getter
@NoArgsConstructor
public class AuthApp {
    @Id
    private UUID id;

    @Column(nullable = false)
    private String name;

    @Column(name = "backend_audience", nullable = false, unique = true)
    private String backendAudience;
}
