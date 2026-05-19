package com.auth.distributedauthservice.util;

import com.auth.distributedauthservice.config.JwtProperties;
import com.nimbusds.jwt.JWTClaimsSet;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ResourceLoader;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class JwtUtilTest {

    private JwtUtil jwtUtil;

    @BeforeEach
    void setUp() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        KeyPair keyPair = gen.generateKeyPair();

        byte[] nl = new byte[]{'\n'};
        String privatePem = "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, nl).encodeToString(keyPair.getPrivate().getEncoded())
                + "\n-----END PRIVATE KEY-----";
        String publicPem = "-----BEGIN PUBLIC KEY-----\n"
                + Base64.getMimeEncoder(64, nl).encodeToString(keyPair.getPublic().getEncoded())
                + "\n-----END PUBLIC KEY-----";

        JwtProperties props = new JwtProperties();
        props.setPrivateKey("classpath:keys/private.pem");
        props.setPublicKey("classpath:keys/public.pem");
        props.setAccessTokenExpiry(900);
        props.setRefreshTokenExpiry(604800);

        ResourceLoader loader = mock(ResourceLoader.class);
        when(loader.getResource("classpath:keys/private.pem"))
                .thenReturn(new ByteArrayResource(privatePem.getBytes()));
        when(loader.getResource("classpath:keys/public.pem"))
                .thenReturn(new ByteArrayResource(publicPem.getBytes()));

        jwtUtil = new JwtUtil(props, loader);
        jwtUtil.init();
    }

    @Test
    void generateAccessToken_producesThreePartJwt() {
        String token = jwtUtil.generateAccessToken("user@example.com", List.of("USER"));
        assertThat(token).isNotBlank();
        assertThat(token.split("\\.")).hasSize(3);
    }

    @Test
    void validateAccessToken_returnsCorrectClaims() {
        String token = jwtUtil.generateAccessToken("user@example.com", List.of("USER", "ADMIN"));

        JWTClaimsSet claims = jwtUtil.validateAccessToken(token);

        assertThat(claims.getSubject()).isEqualTo("user@example.com");
        assertThat(claims.getIssuer()).isEqualTo("distributed-auth-service");
        assertThat(claims.getClaim("roles")).asList()
                .containsExactlyInAnyOrder("USER", "ADMIN");
        assertThat(claims.getClaim("type")).isEqualTo("access");
    }

    @Test
    void extractEmail_returnsSubjectFromToken() {
        String token = jwtUtil.generateAccessToken("test@example.com", List.of("USER"));
        assertThat(jwtUtil.extractEmail(token)).isEqualTo("test@example.com");
    }

    @Test
    void generateRefreshToken_isNonBlankUuid() {
        String token = jwtUtil.generateRefreshToken();
        assertThat(token).isNotBlank().matches("[0-9a-f\\-]{36}");
    }

    @Test
    void generateRefreshToken_eachCallProducesUniqueValue() {
        assertThat(jwtUtil.generateRefreshToken()).isNotEqualTo(jwtUtil.generateRefreshToken());
    }

    @Test
    void validateAccessToken_tamperedSignature_throws() {
        String token = jwtUtil.generateAccessToken("user@example.com", List.of("USER"));
        String tampered = token.substring(0, token.lastIndexOf('.') + 1) + "invalidsig";

        assertThatThrownBy(() -> jwtUtil.validateAccessToken(tampered))
                .isInstanceOf(RuntimeException.class);
    }

    @Test
    void validateAccessToken_malformedToken_throws() {
        assertThatThrownBy(() -> jwtUtil.validateAccessToken("not.a.jwt"))
                .isInstanceOf(RuntimeException.class);
    }
}
