package org.kush.vaultyauth.database.model;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import lombok.*;

import java.util.UUID;

@Entity
@Data
@Builder
@Table(name = "users", uniqueConstraints = @UniqueConstraint(name = "uc_users_client_email", columnNames = {"client_id", "email"}))
@NoArgsConstructor
@AllArgsConstructor
public class User
{
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(unique = true)
    @NotBlank
    private String username;

    @Column(nullable = false)
    @NotBlank
    private String email;

    @Column
    @NotBlank
    @ToString.Exclude
    private String password;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "client_id", nullable = false)
    private Client client;

}
