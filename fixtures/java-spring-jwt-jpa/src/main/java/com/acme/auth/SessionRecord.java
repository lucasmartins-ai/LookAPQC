package com.acme.auth;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

@Entity
@Table(name = "signing_keys")
public class SessionRecord {
    @Id
    private Long id;

    @Column(length = 255)
    private String publicKey;

    @Column(length = 64)
    private String username;
}
