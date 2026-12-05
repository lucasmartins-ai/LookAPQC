package com.acme.auth;

import java.security.PrivateKey;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AuthController {
    private final PrivateKey signingKey;

    public AuthController(SigningKeys keys) {
        this.signingKey = keys.current().getPrivate();
    }

    @PostMapping("/login")
    public ResponseEntity<Void> login(String subject) {
        String token = Jwts.builder()
                .subject(subject)
                .signWith(signingKey, SignatureAlgorithm.RS256)
                .compact();
        ResponseCookie cookie = ResponseCookie.from("access_token", token)
                .httpOnly(true)
                .secure(true)
                .path("/")
                .build();
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .build();
    }
}
