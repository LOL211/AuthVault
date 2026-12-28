package org.kush.vaultyauth.database.model;

import jakarta.persistence.*;
import lombok.Data;

import java.util.Set;
import java.util.UUID;

@Entity
@Data
@Table(name = "client")
public class Client
{
    @Id
    private UUID clientId;

    @ManyToOne(fetch = FetchType.EAGER, optional = false)
    @JoinColumn(name = "app_id", nullable = false)
    private AuthApp app;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ClientGrantType grantType;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "client_scopes", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "scope")
    private Set<String> clientScopes;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "client_user_scopes", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "scope")
    private Set<String> userScopes;

    @Column
    private String clientSecret;

    @Column(unique = true)
    private String clientName;
}
