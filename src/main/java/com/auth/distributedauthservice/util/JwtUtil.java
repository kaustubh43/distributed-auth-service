package com.auth.distributedauthservice.util;

import com.auth.distributedauthservice.config.JwtProperties;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.*;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.*;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@Component
public class JwtUtil {

    private final JwtProperties jwtProperties;
    private final ResourceLoader resourceLoader;

    private RSAPrivateKey privateKey;
    private RSAPublicKey publicKey;

    public JwtUtil(JwtProperties jwtProperties, ResourceLoader resourceLoader) {
        this.jwtProperties = jwtProperties;
        this.resourceLoader = resourceLoader;
    }

    /**
     * Runs once after Spring constructs this bean.
     * Loads the PEM files from classpath and parses them into
     * Java RSA key objects that Nimbus can use for signing/verification.
     */
    @PostConstruct
    public void init() throws Exception {
        this.privateKey = loadPrivateKey(jwtProperties.getPrivateKey());
        this.publicKey = loadPublicKey(jwtProperties.getPublicKey());
    }

    /**
     * Creates a signed JWT access token.
     *
     * RS256 = RSA Signature with SHA-256.
     * The token is signed with the PRIVATE key.
     * Anyone with the PUBLIC key can verify it — without knowing the secret.
     * This is why resource servers can validate tokens independently.
     */
    public String generateAccessToken(String email, List<String> roles) {
        try {
            JWSSigner signer = new RSASSASigner(privateKey);

            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(email)                                      // who this token is for
                .issuer("distributed-auth-service")                  // who issued it
                .issueTime(Date.from(Instant.now()))
                .expirationTime(Date.from(
                    Instant.now().plusSeconds(jwtProperties.getAccessTokenExpiry())
                ))
                .jwtID(UUID.randomUUID().toString())                 // unique token ID (for revocation)
                .claim("roles", roles)
                .claim("type", "access")
                .build();

            SignedJWT signedJWT = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID("auth-service-key-1")                     // identifies which key was used
                    .build(),
                claims
            );

            signedJWT.sign(signer);
            return signedJWT.serialize();                            // compact string: header.payload.signature

        } catch (Exception e) {
            throw new RuntimeException("Failed to generate access token", e);
        }
    }

    /**
     * Refresh token is just a secure random string — not a JWT.
     * Why? Because refresh tokens are stored in Redis and looked up directly.
     * They don't need to be self-verifiable like access tokens.
     */
    public String generateRefreshToken() {
        return UUID.randomUUID().toString();
    }

    /**
     * Verifies the JWT signature using the PUBLIC key.
     * If tampered with, the signature won't match — exception is thrown.
     */
    public JWTClaimsSet validateAccessToken(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSVerifier verifier = new RSASSAVerifier(publicKey);

            if (!signedJWT.verify(verifier)) {
                throw new RuntimeException("Invalid JWT signature");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();

            if (claims.getExpirationTime().before(new Date())) {
                throw new RuntimeException("JWT token has expired");
            }

            return claims;

        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("JWT validation failed", e);
        }
    }

    public String extractEmail(String token) {
        try {
            return validateAccessToken(token).getSubject();
        } catch (Exception e) {
            throw new RuntimeException("Failed to extract email from token", e);
        }
    }

    // ─── Private helpers ────────────────────────────────────────────────────────

    private RSAPrivateKey loadPrivateKey(String resourcePath) throws Exception {
        String pem = readResource(resourcePath)
            .replace("-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----", "")
            .replaceAll("\\s", "");

        byte[] decoded = Base64.getDecoder().decode(pem);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return (RSAPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(decoded));
    }

    private RSAPublicKey loadPublicKey(String resourcePath) throws Exception {
        String pem = readResource(resourcePath)
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replaceAll("\\s", "");

        byte[] decoded = Base64.getDecoder().decode(pem);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return (RSAPublicKey) keyFactory.generatePublic(new X509EncodedKeySpec(decoded));
    }

    private String readResource(String resourcePath) throws Exception {
        var resource = resourceLoader.getResource(resourcePath);
        try (InputStream is = resource.getInputStream();
             BufferedReader reader = new BufferedReader(
                 new InputStreamReader(is, StandardCharsets.UTF_8))) {
            return reader.lines().collect(Collectors.joining("\n"));
        }
    }
}