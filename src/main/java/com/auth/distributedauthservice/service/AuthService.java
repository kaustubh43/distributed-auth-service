package com.auth.distributedauthservice.service;

import com.auth.distributedauthservice.config.JwtProperties;
import com.auth.distributedauthservice.model.User;
import com.auth.distributedauthservice.dto.*;
import com.auth.distributedauthservice.repository.UserRepository;
import com.auth.distributedauthservice.util.JwtUtil;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.authentication.*;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.List;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtUtil jwtUtil;
    private final JwtProperties jwtProperties;
    private final StringRedisTemplate redisTemplate;

    public AuthService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager,
            JwtUtil jwtUtil,
            JwtProperties jwtProperties,
            StringRedisTemplate redisTemplate) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtUtil = jwtUtil;
        this.jwtProperties = jwtProperties;
        this.redisTemplate = redisTemplate;
    }

    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.email())) {
            throw new IllegalArgumentException("Email already registered");
        }

        User user = new User();
        user.setEmail(request.email());
        user.setPassword(passwordEncoder.encode(request.password()));  // BCrypt hash
        user.setRole(User.UserRole.USER);
        user.setEnabled(true);

        userRepository.save(user);
        return issueTokens(user.getEmail(), List.of(user.getRole().name()));
    }

    public AuthResponse login(LoginRequest request) {
        // This call does two things:
        // 1. Calls CustomUserDetailsService.loadUserByUsername()
        // 2. Verifies the password using BCryptPasswordEncoder
        // If either fails, it throws AuthenticationException
        authenticationManager.authenticate(
            new UsernamePasswordAuthenticationToken(
                request.email(),
                request.password()
            )
        );

        User user = userRepository.findByEmail(request.email())
            .orElseThrow(() -> new RuntimeException("User not found"));

        return issueTokens(user.getEmail(), List.of(user.getRole().name()));
    }

    private AuthResponse issueTokens(String email, List<String> roles) {
        String accessToken = jwtUtil.generateAccessToken(email, roles);
        String refreshToken = jwtUtil.generateRefreshToken();

        // Store refresh token in Redis with TTL
        // Key pattern: "refresh_token:<token>" → email
        redisTemplate.opsForValue().set(
            "refresh_token:" + refreshToken,
            email,
            Duration.ofSeconds(jwtProperties.getRefreshTokenExpiry())
        );

        return AuthResponse.of(accessToken, refreshToken,
                               jwtProperties.getAccessTokenExpiry());
    }
}