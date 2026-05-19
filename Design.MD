# Distributed Auth Service — Design Document

---

## Table of Contents

1. [What This Service Does](#1-what-this-service-does)
2. [The Big Picture — How It All Fits Together](#2-the-big-picture)
3. [Core Concept: Why Not Just Use Sessions?](#3-core-concept-why-not-just-use-sessions)
4. [JWT Deep Dive — What Is Actually Inside the Token](#4-jwt-deep-dive)
5. [RS256 Signing — Why Asymmetric Keys Matter](#5-rs256-signing)
6. [The Spring Security Filter Chain](#6-the-spring-security-filter-chain)
7. [Registration Flow — Step by Step](#7-registration-flow)
8. [Login Flow — Step by Step](#8-login-flow)
9. [Redis — What It Stores and Why](#9-redis)
10. [Design Decisions and Tradeoffs](#10-design-decisions-and-tradeoffs)
11. [What Each Class Does](#11-what-each-class-does)
12. [What Comes Next](#12-what-comes-next)

---

## 1. What This Service Does

This is a **standalone authentication and authorization server**. It is not part of your business logic — it is the service that every other service in your system trusts for identity.

Its responsibilities:
- Register new users (store credentials securely in MySQL)
- Authenticate users (verify credentials, issue tokens)
- Issue signed JWT access tokens (short-lived, 15 minutes)
- Issue refresh tokens (long-lived, 7 days, stored in Redis)
- Eventually: revoke tokens, expose public keys for other services to verify JWTs independently

What it does NOT do:
- It does not handle business logic (orders, products, etc.)
- It does not store sessions
- It does not know or care what the user is doing after they log in

---

## 2. The Big Picture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Distributed Auth Service                     │
│                                                                 │
│   POST /api/auth/register  ──►  Validate → Hash → Save → JWT   │
│   POST /api/auth/login     ──►  Verify → Authenticate → JWT    │
│                                                                 │
│   ┌──────────────┐    ┌─────────────────┐    ┌──────────────┐  │
│   │    MySQL     │    │      Redis      │    │  RSA Keys    │  │
│   │              │    │                 │    │              │  │
│   │ stores users │    │ stores refresh  │    │ private.pem  │  │
│   │ (email +     │    │ tokens with TTL │    │ signs JWTs   │  │
│   │  bcrypt hash)│    │                 │    │              │  │
│   └──────────────┘    └─────────────────┘    │ public.pem   │  │
│                                              │ verifies JWTs│  │
│                                              └──────────────┘  │
└─────────────────────────────────────────────────────────────────┘
         │
         │  issues JWT access token + refresh token
         ▼
┌─────────────────┐
│   Client App    │  stores tokens, sends access token on every request
└─────────────────┘
         │
         │  Authorization: Bearer <access_token>
         ▼
┌─────────────────┐
│ Resource Server │  verifies JWT signature using public key — no DB call needed
│ (protected API) │
└─────────────────┘
```

The key insight: once the auth service issues a JWT, **any other service can verify it using only the public key** — without calling the auth service again. This is what makes it scale.

---

## 3. Core Concept: Why Not Just Use Sessions?

This is the most important concept to understand before anything else.

### The Old Way: Sessions (Stateful)

```
1. User logs in
2. Server creates a session object in memory (or DB)
3. Server sends back a session ID cookie
4. On every request, client sends the cookie
5. Server looks up the session ID in its store to know who you are
```

**Problem at scale:**

If you have 3 instances of your service running:
```
Request 1 → hits Server A (session stored here) ✅
Request 2 → hits Server B (no session here) ❌ — logged out!
```

You need sticky sessions or a shared session store — both are painful.

### The New Way: Tokens (Stateless)

```
1. User logs in
2. Server creates a signed JWT containing the user's identity
3. Server sends back the JWT — stores NOTHING itself
4. On every request, client sends the JWT in the Authorization header
5. Server verifies the signature mathematically — no DB lookup needed
```

**Why it scales:** Every server instance can verify any token independently because they all have the public key. There is no shared state to synchronize.

**The catch:** You cannot invalidate a JWT before it expires. If a user logs out, their token is still technically valid until expiry. This is solved in Phase 4 with a Redis revocation blacklist.

This tradeoff — stateless verification vs inability to instantly revoke — is a deliberate design decision, not a bug.

---

## 4. JWT Deep Dive

A JWT looks like this:

```
eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJrYXVzdHViaEB0ZXN0LmNvbSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
```

It is three Base64-encoded sections separated by dots:

```
HEADER . PAYLOAD . SIGNATURE
```

### Header
```json
{
  "alg": "RS256",
  "kid": "auth-service-key-1"
}
```
- `alg`: the signing algorithm used (RS256 = RSA + SHA-256)
- `kid`: key ID — tells the verifier which public key to use (useful when rotating keys)

### Payload (Claims)
```json
{
  "sub": "kaustubh@test.com",
  "iss": "distributed-auth-service",
  "iat": 1715000000,
  "exp": 1715000900,
  "jti": "550e8400-e29b-41d4-a716-446655440000",
  "roles": ["ROLE_USER"],
  "type": "access"
}
```

| Claim | Meaning | Why it's there |
|-------|---------|----------------|
| `sub` | Subject — who this token belongs to | Identity |
| `iss` | Issuer — who created the token | Trust anchor |
| `iat` | Issued at timestamp | Audit trail |
| `exp` | Expiry timestamp | Token lifetime enforcement |
| `jti` | JWT ID — unique identifier for this token | Revocation (Phase 4) |
| `roles` | User's permissions | Authorization decisions |
| `type` | "access" or "refresh" | Prevent using refresh token as access token |

### Signature
The signature is created by:
```
RS256(Base64(header) + "." + Base64(payload), privateKey)
```

If anyone tampers with the header or payload, the signature will no longer match and verification will fail. The payload is **not encrypted** — anyone can decode it. It is only **signed** — no one can tamper with it without the private key.

**Important:** Never put sensitive data (passwords, credit card numbers) in a JWT payload.

---

## 5. RS256 Signing

### Why Two Keys Instead of One?

There are two approaches to JWT signing:

**HS256 — Symmetric (single secret key):**
```
Sign:   HMAC-SHA256(payload, secret)
Verify: HMAC-SHA256(payload, secret) — needs the SAME secret
```

Problem: every service that needs to verify JWTs must have the secret. If any service is compromised, the secret leaks and anyone can forge tokens.

**RS256 — Asymmetric (key pair):**
```
Sign:   RSA-SHA256(payload, privateKey)   — only auth service can do this
Verify: RSA-SHA256(payload, publicKey)    — any service can do this
```

The private key never leaves the auth service. The public key is shared freely. A compromised resource server cannot forge tokens — it can only verify them.

### Your Key Files

```
private.pem  →  stays in auth service only  →  used to SIGN tokens
public.pem   →  shared with all services     →  used to VERIFY tokens
```

In Phase 5, you will expose the public key at `/.well-known/jwks.json` so resource servers can fetch it automatically.

### How the Keys Are Loaded

On startup, `JwtUtil.init()` reads both PEM files from the classpath:

```
classpath:keys/private.pem
    ↓ strip PEM headers
    ↓ Base64 decode
    ↓ PKCS8EncodedKeySpec
    → RSAPrivateKey (Java object)

classpath:keys/public.pem
    ↓ strip PEM headers
    ↓ Base64 decode
    ↓ X509EncodedKeySpec
    → RSAPublicKey (Java object)
```

These key objects are held in memory for the lifetime of the application and reused on every token operation.

---

## 6. The Spring Security Filter Chain

This is the most commonly misunderstood part of Spring Security.

### What It Actually Is

Spring Security is a chain of servlet filters that sits in front of your controllers:

```
HTTP Request
     │
     ▼
┌─────────────────────────────────────────────┐
│              Filter Chain                   │
│                                             │
│  1. SecurityContextPersistenceFilter        │ loads who the user is
│  2. UsernamePasswordAuthenticationFilter    │ handles form login
│  3. BasicAuthenticationFilter              │ handles Basic Auth
│  4. BearerTokenAuthenticationFilter        │ handles JWT tokens
│  5. ExceptionTranslationFilter             │ converts 401/403
│  6. AuthorizationFilter                    │ final allow/deny
│                                             │
└─────────────────────────────────────────────┘
     │
     ▼
  Your Controller
```

Every "magic" Spring Security behavior maps to exactly one of these filters.

### What You Configured and Why

```java
http
  .csrf(disable)                         // No sessions = no CSRF risk
  .sessionManagement(STATELESS)          // Never create HttpSession
  .authorizeHttpRequests(...)            // Rules: what's public, what's protected
  .formLogin(disable)                    // No HTML login page
  .httpBasic(disable)                    // No Basic Auth header
```

**Why disable CSRF?**
CSRF attacks work by tricking a browser into sending a cookie to your server from a malicious site. Since you're using JWT in the Authorization header (not cookies), the browser never automatically sends your token — the attack vector doesn't exist.

**Why STATELESS session management?**
With `STATELESS`, Spring never creates or checks an `HttpSession`. Every request must prove its identity via the JWT it carries. This is what makes horizontal scaling work.

### The Authentication Flow Inside Spring Security

When `authenticationManager.authenticate()` is called during login:

```
AuthenticationManager (ProviderManager)
    │
    ▼
DaoAuthenticationProvider
    │
    ├── calls UserDetailsService.loadUserByUsername(email)
    │       │
    │       └── hits MySQL → returns UserDetails object
    │
    └── calls PasswordEncoder.matches(rawPassword, hashedPassword)
            │
            ├── true  → returns authenticated Authentication object
            └── false → throws BadCredentialsException
```

Notice that `loadUserByUsername` only loads the user — it does NOT check the password. The password check is done by `DaoAuthenticationProvider` using `BCryptPasswordEncoder`. This separation of concerns is intentional.

---

## 7. Registration Flow — Step by Step

```
POST /api/auth/register
Body: { "email": "user@test.com", "password": "password123" }

Step 1: AuthController.register()
    │  @Valid triggers Jakarta Validation
    │  Checks @Email, @NotBlank, @Size on the request DTO
    │
    ▼
Step 2: AuthService.register()
    │  userRepository.existsByEmail(email)
    │  → if true: throw IllegalArgumentException("Email already registered")
    │
    ▼
Step 3: Password Hashing
    │  passwordEncoder.encode("password123")
    │  → BCrypt with cost factor 12
    │  → "$2a$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
    │  → this hash is what gets stored — never the plain password
    │
    ▼
Step 4: Save to MySQL
    │  user = User.builder().email().password(hash).role("ROLE_USER").build()
    │  userRepository.save(user)
    │  → INSERT INTO users (email, password, role, enabled, created_at)
    │
    ▼
Step 5: Issue Tokens (issueTokens())
    │  accessToken  = jwtUtil.generateAccessToken(email, roles)
    │  refreshToken = UUID.randomUUID().toString()
    │
    ▼
Step 6: Store Refresh Token in Redis
    │  Key:   "refresh_token:<uuid>"
    │  Value: "user@test.com"
    │  TTL:   604800 seconds (7 days)
    │  → if this key doesn't exist, the refresh token is invalid/expired
    │
    ▼
Step 7: Return AuthResponse
    {
      "accessToken": "eyJ...",
      "refreshToken": "550e8400-...",
      "tokenType": "Bearer",
      "expiresIn": 900
    }
```

### Why BCrypt Cost Factor 12?

BCrypt is deliberately slow. The cost factor controls how slow:

| Cost | Time per hash | Use case |
|------|--------------|---------|
| 4    | ~1ms          | Testing only |
| 10   | ~100ms        | Acceptable minimum |
| 12   | ~300ms        | Good balance |
| 14   | ~1000ms       | High security, slower UX |

Cost 12 means an attacker who steals your database must spend ~300ms per password guess. At scale, brute forcing becomes computationally expensive. The login endpoint handles one hash per request — 300ms is acceptable.

---

## 8. Login Flow — Step by Step

```
POST /api/auth/login
Body: { "email": "user@test.com", "password": "password123" }

Step 1: AuthController.login()
    │  @Valid validation same as register
    │
    ▼
Step 2: AuthService.login()
    │  authenticationManager.authenticate(
    │      new UsernamePasswordAuthenticationToken(email, password)
    │  )
    │
    ▼
Step 3: DaoAuthenticationProvider (inside Spring Security)
    │  → calls CustomUserDetailsService.loadUserByUsername("user@test.com")
    │      → SELECT * FROM users WHERE email = ?
    │      → wraps User entity in Spring's UserDetails object
    │
    │  → calls BCryptPasswordEncoder.matches("password123", storedHash)
    │      → if false: throws BadCredentialsException
    │      → GlobalExceptionHandler catches it → 401 Unauthorized
    │
    ▼
Step 4: Back in AuthService — authentication passed
    │  userRepository.findByEmail(email) to get the User entity
    │  issueTokens(email, roles)
    │
    ▼
Step 5: Same as registration Step 5-7
    → Generate access token (JWT, signed RS256)
    → Generate refresh token (UUID, stored in Redis)
    → Return AuthResponse
```

---

## 9. Redis

### What Is Stored

```
Key pattern:    "refresh_token:<uuid>"
Value:          "user@test.com"
TTL:            604800 seconds (7 days)
```

Example:
```
refresh_token:550e8400-e29b-41d4-a716-446655440000  →  "kaustubh@test.com"  (expires in 7 days)
```

### Why Redis and Not MySQL?

| Concern | Redis | MySQL |
|---------|-------|-------|
| Lookup speed | O(1), in-memory | Disk I/O, index lookup |
| TTL support | Native, automatic expiry | Requires scheduled cleanup jobs |
| Appropriate for | Ephemeral session-like data | Persistent business data |
| Token expiry cleanup | Automatic | Manual |

Refresh tokens are ephemeral — they expire and become worthless. Redis handles TTL natively and automatically removes expired keys. MySQL would require a cron job to clean up expired rows.

### Planned Redis Keys (Full Project)

```
refresh_token:<uuid>          →  email           (current, Phase 1)
revoked_token:<jti>           →  "1"             (Phase 4 — blacklist)
rate_limit:login:<ip>         →  token bucket    (Phase 4 — Lua script)
```

---

## 10. Design Decisions and Tradeoffs

### Decision 1: Access Token Expiry = 15 Minutes

**Why short?** If a token is stolen, the attacker's window is limited to 15 minutes. After that, it's worthless.

**Tradeoff:** Users must refresh tokens frequently. Mitigated by the refresh token flow (transparent to the user if implemented in the client).

### Decision 2: Refresh Token = UUID (Not JWT)

Refresh tokens are random UUIDs stored in Redis, not JWTs. This means:
- They CAN be invalidated (delete the Redis key = token is dead)
- They require a Redis lookup to validate (not stateless)
- They are opaque — an attacker who intercepts one cannot decode any information from it

Access tokens are JWTs (stateless verification). Refresh tokens are opaque references (stateful, revocable). Different tools for different jobs.

### Decision 3: RS256 Over HS256

HS256 uses a single shared secret. If any service that verifies tokens is compromised, the secret leaks and an attacker can forge tokens for any user.

RS256 uses a key pair. The private key never leaves the auth service. Resource servers only ever see the public key. A compromised resource server cannot forge tokens.

### Decision 4: `ddl-auto=update` (Development Only)

Currently set to `update` which lets Hibernate auto-create/alter tables. This is fine for development but **must be changed to `validate` or `none` in production**, with schema migrations handled by Flyway or Liquibase. The reason: `update` can silently alter production schema in unexpected ways.

### Decision 5: Separate Auth Service vs Embedded Security

An embedded approach would add `spring-boot-starter-security` to each microservice and handle auth there. This service is standalone — all auth logic lives in one place.

| Approach | Pros | Cons |
|----------|------|------|
| Embedded | Simple for small systems | Duplicated logic, harder to update |
| Standalone (this) | Single source of truth, easier to audit, rotate keys in one place | Extra network hop for token issuance |

For distributed systems targeting MAANG-scale, standalone is the correct choice.

---

## 11. What Each Class Does

```
config/
  SecurityConfig.java          The filter chain — defines all security rules.
                                Disables sessions, form login, CSRF.
                                Wires DaoAuthenticationProvider with your
                                UserDetailsService and PasswordEncoder.

  JwtProperties.java           Binds auth.jwt.* from application.properties
                                into a typed Java object. Clean alternative
                                to @Value annotations everywhere.

  GlobalExceptionHandler.java  Catches exceptions thrown anywhere in the app
                                and converts them to clean JSON error responses.
                                Without this, Spring returns raw 500 HTML.

domain/
  User.java                    JPA entity — maps to the `users` table in MySQL.
                                Holds email, bcrypt-hashed password, role, enabled flag.

repository/
  UserRepository.java          Spring Data JPA interface. Spring generates the
                                SQL automatically from method names like
                                findByEmail() and existsByEmail().

service/
  CustomUserDetailsService.java  Spring Security's bridge to your database.
                                  Called by DaoAuthenticationProvider during login.
                                  Loads user by email, wraps in UserDetails object.
                                  Does NOT check the password — that's the provider's job.

  AuthService.java             Core business logic for register and login.
                                Calls authenticationManager for credential verification,
                                issues tokens, stores refresh tokens in Redis.

util/
  JwtUtil.java                 All JWT operations live here.
                                - Loads RSA keys from PEM files on startup (@PostConstruct)
                                - generateAccessToken(): signs JWT with RS256 private key
                                - generateRefreshToken(): returns random UUID
                                - validateAccessToken(): verifies signature + expiry
                                - extractEmail(): pulls subject claim from token

dto/
  RegisterRequest.java         Incoming data for /register. Java record with
                                Jakarta Validation annotations (@Email, @Size).

  LoginRequest.java            Incoming data for /login.

  AuthResponse.java            Outgoing token response. Contains accessToken,
                                refreshToken, tokenType ("Bearer"), expiresIn.

controller/
  AuthController.java          HTTP layer only. Takes requests, calls AuthService,
                                returns responses. No business logic here.
```

---

## 12. What Comes Next

### Phase 2 — JWT Authentication Filter
Intercept every incoming request, extract the JWT from the `Authorization: Bearer <token>` header, validate it, and load the user into Spring's `SecurityContext` so controllers can call `Authentication auth = SecurityContextHolder.getContext().getAuthentication()`.

### Phase 3 — OAuth2 Authorization Server
Configure Spring Authorization Server to handle the full OAuth2 Authorization Code flow with PKCE. Register OAuth clients in MySQL. Implement `/oauth2/authorize`, `/oauth2/token`, `/userinfo`.

### Phase 4 — Token Revocation + Rate Limiting
- JWT blacklist using Redis SET with TTL matching token expiry
- Lua script for atomic check-and-blacklist (solves the stateless revocation problem)
- Rate limit `/login` and `/token` with token bucket Lua script

### Phase 5 — JWKS Endpoint + Hardening
- Expose `/.well-known/jwks.json` with the public key in JWK format
- Resource servers fetch the public key automatically from this endpoint
- Scope-based authorization (`read:users`, `write:posts`)
- Audit logging for every auth event
- Integration tests with Testcontainers

---

*This document covers Phase 1 of the Distributed Auth Service. Update it as each phase is completed.*