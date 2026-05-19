package com.auth.distributedauthservice.service;

import com.auth.distributedauthservice.config.JwtProperties;
import com.auth.distributedauthservice.dto.AuthResponse;
import com.auth.distributedauthservice.dto.LoginRequest;
import com.auth.distributedauthservice.dto.RegisterRequest;
import com.auth.distributedauthservice.model.User;
import com.auth.distributedauthservice.repository.UserRepository;
import com.auth.distributedauthservice.util.JwtUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock UserRepository userRepository;
    @Mock PasswordEncoder passwordEncoder;
    @Mock AuthenticationManager authenticationManager;
    @Mock JwtUtil jwtUtil;
    @Mock JwtProperties jwtProperties;
    @Mock StringRedisTemplate redisTemplate;
    @Mock ValueOperations<String, String> valueOps;

    @InjectMocks AuthService authService;

    @Test
    void register_newEmail_savesUserAndReturnsTokens() {
        when(userRepository.existsByEmail("new@example.com")).thenReturn(false);
        when(passwordEncoder.encode("password123")).thenReturn("$2a$hashed");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
        when(jwtUtil.generateAccessToken(eq("new@example.com"), any())).thenReturn("access-tok");
        when(jwtUtil.generateRefreshToken()).thenReturn("refresh-tok");
        when(jwtProperties.getAccessTokenExpiry()).thenReturn(900L);
        when(jwtProperties.getRefreshTokenExpiry()).thenReturn(604800L);
        when(redisTemplate.opsForValue()).thenReturn(valueOps);

        AuthResponse response = authService.register(new RegisterRequest("new@example.com", "password123"));

        assertThat(response.accessToken()).isEqualTo("access-tok");
        assertThat(response.refreshToken()).isEqualTo("refresh-tok");
        assertThat(response.tokenType()).isEqualTo("Bearer");
        assertThat(response.expiresIn()).isEqualTo(900L);
        verify(userRepository).save(argThat(u ->
                u.getEmail().equals("new@example.com") &&
                u.getPassword().equals("$2a$hashed") &&
                u.getRole() == User.UserRole.USER
        ));
    }

    @Test
    void register_duplicateEmail_throwsIllegalArgument() {
        when(userRepository.existsByEmail("taken@example.com")).thenReturn(true);

        assertThatThrownBy(() ->
                authService.register(new RegisterRequest("taken@example.com", "password123")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("already registered");

        verify(userRepository, never()).save(any());
    }

    @Test
    void login_validCredentials_authenticatesAndReturnsTokens() {
        User user = new User();
        user.setEmail("user@example.com");
        user.setRole(User.UserRole.USER);

        when(userRepository.findByEmail("user@example.com")).thenReturn(Optional.of(user));
        when(jwtUtil.generateAccessToken(eq("user@example.com"), eq(java.util.List.of("USER"))))
                .thenReturn("access-tok");
        when(jwtUtil.generateRefreshToken()).thenReturn("refresh-tok");
        when(jwtProperties.getAccessTokenExpiry()).thenReturn(900L);
        when(jwtProperties.getRefreshTokenExpiry()).thenReturn(604800L);
        when(redisTemplate.opsForValue()).thenReturn(valueOps);

        AuthResponse response = authService.login(new LoginRequest("user@example.com", "pass"));

        assertThat(response.accessToken()).isEqualTo("access-tok");
        verify(authenticationManager).authenticate(
                argThat(token -> token instanceof UsernamePasswordAuthenticationToken &&
                        token.getPrincipal().equals("user@example.com"))
        );
    }

    @Test
    void login_badCredentials_propagatesException() {
        doThrow(new BadCredentialsException("bad")).when(authenticationManager).authenticate(any());

        assertThatThrownBy(() ->
                authService.login(new LoginRequest("user@example.com", "wrong")))
                .isInstanceOf(BadCredentialsException.class);

        verify(userRepository, never()).findByEmail(any());
    }

    @Test
    void login_refreshTokenStoredInRedisWithTtl() {
        User user = new User();
        user.setEmail("user@example.com");
        user.setRole(User.UserRole.USER);

        when(userRepository.findByEmail("user@example.com")).thenReturn(Optional.of(user));
        when(jwtUtil.generateAccessToken(any(), any())).thenReturn("access-tok");
        when(jwtUtil.generateRefreshToken()).thenReturn("the-refresh-token");
        when(jwtProperties.getAccessTokenExpiry()).thenReturn(900L);
        when(jwtProperties.getRefreshTokenExpiry()).thenReturn(604800L);
        when(redisTemplate.opsForValue()).thenReturn(valueOps);

        authService.login(new LoginRequest("user@example.com", "pass"));

        verify(valueOps).set(
                eq("refresh_token:the-refresh-token"),
                eq("user@example.com"),
                eq(java.time.Duration.ofSeconds(604800))
        );
    }
}
