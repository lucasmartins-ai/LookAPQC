package com.acme.auth;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

public class SigningKeys {
    private final KeyPair current;

    public SigningKeys() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        this.current = generator.generateKeyPair();
    }

    public KeyPair current() {
        return current;
    }
}
