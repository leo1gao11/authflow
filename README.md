# AuthFlow

[![CI](https://github.com/leo1gao11/authflow/actions/workflows/ci.yml/badge.svg)](https://github.com/leo1gao11/authflow/actions/workflows/ci.yml)

A central authentication service built on **Spring Security**. It provides:

- email / password login that issues **RS256-signed JWT** access tokens;
- **OAuth2 social login** with GitHub and Google;
- **role-based access control** (`USER`, `ADMIN`) enforced by URL rules and method security;
- **refresh-token rotation with reuse detection**;
- brute-force lockout and immediate sign-out on password change or account disablement.

Other services can verify tokens on their own with the public key published at `/.well-known/jwks.json`, so they never need to call AuthFlow on each request.

**Stack:** Java 21 · Spring Boot 3.5 · Spring Security 6 (resource server, OAuth2 client, method security) · Nimbus JOSE + JWT · PostgreSQL 16 · Flyway · Testcontainers · Docker · GitHub Actions

---

## How it fits together

```mermaid
flowchart LR
    SPA[Web / mobile client] -- "1. login / refresh" --> AF[AuthFlow]
    SPA -- "2. Bearer access token" --> API[Any other service]
    API -. "3. fetch public key once (JWKS)" .-> AF
    AF --- DB[(PostgreSQL<br/>users · roles · refresh tokens)]
    AF <-- OAuth2 --> GH[GitHub / Google]
```

| Token | Format | Lifetime | Stored server-side | Purpose |
|---|---|---|---|---|
| Access token | JWT, RS256, claims `sub`, `roles`, `email`, `jti` | 15 min | No | Sent on every API call; verified locally |
| Refresh token | 256-bit random string | 14 days | SHA-256 hash only | Gets a new token pair; rotated on every use |

## Flows

### Password login and refresh rotation

```mermaid
sequenceDiagram
    participant C as Client
    participant A as AuthFlow
    C->>A: POST /api/auth/login (email, password)
    A->>A: AuthenticationManager → DaoAuthenticationProvider<br/>(BCrypt check, locked / disabled checks)
    A-->>C: access token (15 min) + refresh token R1
    Note over C: ...access token expires...
    C->>A: POST /api/auth/refresh (R1)
    A->>A: R1 revoked, R2 issued in the same family
    A-->>C: new access token + R2
    Note over C,A: If R1 is ever presented again, it was copied:<br/>the whole family (R1, R2, ...) is revoked → 401
```

### Social login (GitHub / Google)

```mermaid
sequenceDiagram
    participant B as Browser (SPA)
    participant A as AuthFlow
    participant P as GitHub / Google
    B->>A: GET /oauth2/authorization/github
    A-->>B: 302 to provider (client_id, state)
    B->>P: user approves
    P-->>B: 302 /login/oauth2/code/github?code&state
    B->>A: callback
    A->>P: exchange code, fetch profile (Spring Security)
    A->>A: find or link or create user, store a one-time login code (60 s)
    A-->>B: 302 https://app/oauth/callback?code=ONE_TIME_CODE
    B->>A: POST /api/auth/oauth2/exchange {code}
    A-->>B: access token + refresh token
```

---

## Design decisions

### Stateless JWTs, signed asymmetrically

Access tokens are self-contained, so a resource server checks the signature, `exp` and `iss` without touching the database. RS256 rather than HS256 means only AuthFlow holds the signing key, while every other service only needs the public key. The key id (`kid`) is the key's RFC 7638 thumbprint, which allows key rotation through the JWKS endpoint.

The trade-off is that a stateless token cannot be revoked. The 15-minute lifetime limits that window, and every **refresh re-reads the user from the database**. Role changes, disabling and password changes therefore take effect within one access-token lifetime. A test checks this: after a role change, the old token is still `403` and the refreshed one is `200`.

### Refresh-token rotation with reuse detection

- Refresh tokens are opaque random values. Only a **SHA-256 hash** is stored, so a database leak does not leak usable tokens. A fast hash is fine here because the input is 256 random bits, not a password.
- Each refresh **revokes the presented token and issues a new one** in the same *family*.
- If an already-rotated token comes back, someone else has a copy, and the server cannot tell the thief from the owner. So **the whole family is revoked** (RFC 9700 §4.14). The token row is read with `SELECT … FOR UPDATE`, so two simultaneous refreshes with the same token can never both succeed.
- Subtle point: the revocation has to be committed even though the request then fails with `401`. The transaction uses `noRollbackFor = ApiException.class` for this reason.
- Logout revokes one family (one device). A password change or account disable revokes all of them.

### Spring Security, used as intended

- Password login goes through `AuthenticationManager` → `DaoAuthenticationProvider` with a custom `UserDetailsService`. Spring Security therefore handles the BCrypt check, the locked and disabled flags, and **timing-attack protection** for unknown emails.
- Passwords are hashed with a `DelegatingPasswordEncoder` (`{bcrypt}…`), so the algorithm can be upgraded later without a migration.
- There are **two `SecurityFilterChain`s**. The OAuth2 login chain needs a short session for the OAuth2 `state` parameter. The API chain is stateless (`SessionCreationPolicy.STATELESS`, resource server with JWT). CSRF protection is off there because no cookies are used for authentication.
- **Defence in depth for RBAC:** `/api/admin/**` requires `ROLE_ADMIN` in the URL rules, and `AdminController` repeats it with `@PreAuthorize("hasRole('ADMIN')")`. A `JwtAuthenticationConverter` maps the `roles` claim to `ROLE_*` authorities.

### Social login without tokens in URLs

After the provider callback, AuthFlow never puts tokens in the redirect: they would end up in browser history, server logs and `Referer` headers. Instead it redirects to a **single configured front-end URL**, which prevents open redirects, with a **one-time code** valid for 60 seconds. The front end exchanges the code once, by `POST`, for tokens. This is the same idea as the OAuth2 authorization-code grant.

**Account linking rules:**

1. A known `(provider, provider_user_id)` pair maps to its user.
2. A **provider-verified** email (Google's `email_verified`) links to an existing account with that email.
3. Otherwise a new account is created. An unverified email, such as a GitHub profile email that anyone can set to any address, is **never** used to join an existing account, because that would allow account takeover. A test covers this.

### Brute-force protection and enumeration

- After 5 wrong passwords the account is locked for 15 minutes (`423 Locked`), even if the correct password is then given.
- A wrong password and an unknown email return the same `401 INVALID_CREDENTIALS`.

---

## API

| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/auth/register` | — | Create an account |
| `POST` | `/api/auth/login` | — | Email + password → token pair |
| `POST` | `/api/auth/refresh` | — | Rotate the refresh token → new pair |
| `POST` | `/api/auth/logout` | — | Revoke this session's refresh tokens |
| `GET` | `/oauth2/authorization/{github\|google}` | — | Start social login (browser redirect) |
| `POST` | `/api/auth/oauth2/exchange` | — | One-time code → token pair |
| `GET` | `/api/me` | user | Current user, roles and linked providers |
| `PUT` | `/api/me/password` | user | Change password; signs out every session |
| `GET` | `/api/admin/users` | admin | List users |
| `PUT` | `/api/admin/users/{id}/roles` | admin | Set roles (admins cannot demote themselves) |
| `POST` | `/api/admin/users/{id}/disable` / `enable` | admin | Disable / enable a user |
| `GET` | `/.well-known/jwks.json` | — | Public signing key(s) |

Errors are RFC 9457 problem details with a stable `code`, for example `INVALID_CREDENTIALS`, `ACCOUNT_LOCKED`, `REFRESH_TOKEN_REUSED` or `INVALID_CODE`. Swagger UI is at `/swagger-ui.html`.

### Using AuthFlow from another Spring service

```yaml
spring:
  security:
    oauth2:
      resourceserver:
        jwt:
          jwk-set-uri: http://authflow:8080/.well-known/jwks.json
          issuer-uri: http://localhost:8080   # must match authflow.jwt.issuer
```

---

## Running locally

```bash
docker compose --profile app up --build
# admin@example.com / change-me-please is created at start-up

curl -s -X POST localhost:8080/api/auth/login -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"change-me-please"}'
```

To try social login, create OAuth apps at GitHub and/or Google with the callback `http://localhost:8080/login/oauth2/code/{github|google}`. Then set `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` (or the `GOOGLE_*` equivalents) and `OAUTH2_REDIRECT_URI`.

For a persistent signing key:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt.pem
export JWT_PRIVATE_KEY_PEM="$(cat jwt.pem)"
```

## Tests

```bash
mvn verify
```

The integration tests run against a real PostgreSQL via Testcontainers and cover:

- registration, login and protected calls; missing, malformed and tampered tokens;
- identical errors for a wrong password and an unknown email; lockout after 5 failures;
- RBAC: `USER` gets `403` on admin endpoints, `ADMIN` gets `200`, and a role change applies at the next refresh;
- refresh rotation, **reuse detection revoking the whole family** (other sessions unaffected), and logout;
- disabled accounts, and password change signing out other sessions;
- verifying an access token using only the public JWKS;
- social login: the redirect to the provider with `state`, account creation, the single-use code, stable identity mapping, linking by verified email, and **refusing account takeover through an unverified email**.

## Possible next steps

- Key rotation with two active keys in the JWKS
- TOTP-based two-factor authentication
- Store refresh tokens in an `HttpOnly`, `SameSite=Strict` cookie for browser clients
- Become a full OAuth2 Authorization Server (Spring Authorization Server) for third-party clients

## License

[MIT](LICENSE)
