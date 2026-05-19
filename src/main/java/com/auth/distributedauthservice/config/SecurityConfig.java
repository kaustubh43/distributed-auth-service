package com.auth.distributedauthservice.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    /**
     * THE most important bean in the whole project.
     *
     * This defines your filter chain — every rule about
     * what's public, what's protected, and how auth works.
     *
     * By defining this bean yourself, you completely replace
     * Spring Boot's auto-configured default chain.
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            // 1. CSRF disabled — we're stateless (JWT), not session-based
            //    CSRF protects session cookies; irrelevant here
            .csrf(AbstractHttpConfigurer::disable)

            // 2. No sessions — every request must carry its own token
            //    STATELESS means Spring will never create an HttpSession
            .sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
            )

            // 3. Define which endpoints are open vs protected
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/auth/**").permitAll()  // login, register, refresh
                .requestMatchers("/actuator/health").permitAll()
                .anyRequest().authenticated()                 // everything else needs a token
            )

            // 4. Disable default form login — you don't want the /login HTML page
            .formLogin(AbstractHttpConfigurer::disable)

            // 5. Disable HTTP Basic — no "Authorization: Basic xxx" header auth
            .httpBasic(AbstractHttpConfigurer::disable);

        return http.build();
    }

    /**
     * BCrypt is the standard for password hashing.
     * Cost factor 12 = ~300ms per hash, good balance of security vs speed.
     * Never store plain text. Never use MD5/SHA1 for passwords.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    /**
     * AuthenticationManager is what you call when someone tries to log in.
     * It delegates to one or more AuthenticationProviders.
     *
     * DaoAuthenticationProvider is the standard one:
     *   - Takes username/password
     *   - Calls UserDetailsService to load the user from DB
     *   - Verifies the password using your PasswordEncoder
     */
    @Bean
    public AuthenticationManager authenticationManager(
            UserDetailsService userDetailsService,
            PasswordEncoder passwordEncoder) {

        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder);

        return new ProviderManager(provider);
    }
}