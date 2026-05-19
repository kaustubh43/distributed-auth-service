# Distributed Auth Service

Short, practical guide to the auth service. For the full architecture and design rationale, see `Design.MD`.

## What it does

- Issues JWT access tokens (RS256) and refresh tokens
- Stores users in MySQL and refresh tokens in Redis
- Provides registration and login endpoints

## Tech stack

- Spring Boot 4
- Spring Security + OAuth2 Authorization Server
- MySQL + Redis
- Testcontainers for integration tests

## Local setup (Docker)

The `docker-compose.yml` uses bind mounts, so data is stored under `./data/` in this repo.

```bash
cd /Users/kaustubhajgaonkar/IdeaProjects/distributed-auth-service
docker-compose up -d
```

To stop containers:

```bash
docker-compose down
```

## Build and test

```bash
./mvnw clean test
```

## Design details

See `Design.MD` for the full design document, flows, and tradeoffs.

