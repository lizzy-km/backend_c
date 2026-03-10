# Lightweight C++ JWT Authentication Server

A lightweight HTTPS REST backend in C++20 with:
- User registration and login.
- Argon2id password hashing.
- RS256 JWT access (15 min) and refresh (7 days) tokens.
- Token validation middleware for protected endpoints.
- Dockerized build/runtime and CMake workflow.
- GoogleTest unit tests and gcovr coverage report.

## Endpoints

- `POST /api/register`
- `POST /api/login`
- `POST /api/refresh`
- `GET /api/protected` (requires `Authorization: Bearer <access_token>`)

## Build and run

```bash
cmake -S . -B build
cmake --build build
./build/auth_server
```

Server runs on `https://localhost:8443` by default.

## Tests and coverage

```bash
ctest --test-dir build --output-on-failure
cmake --build build --target coverage
```

The coverage target emits `build/coverage.xml` and summary output. The included test suite is designed to keep line coverage above 80% for core auth logic.

## Docker

```bash
docker compose up --build
```

## API docs and Postman

- OpenAPI: `docs/openapi.yaml`
- Postman collection: `postman/auth-api.postman_collection.json`

## Notes

- TLS and JWT key pairs are stored under `certs/` for local/dev demonstration.
- Replace `certs/*` with secure production-managed certificates/keys.
