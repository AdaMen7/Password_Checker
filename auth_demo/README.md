# Local authentication demo

This optional example shows how the password scoring engine could be used in a registration system. The Tkinter app does not need this server.

## Run locally

From the repository root, with the virtual environment active:

```bash
python -m pip install -r auth_demo/requirements.txt
python -m uvicorn auth_demo.app:create_app --factory --host 127.0.0.1 --no-proxy-headers
```

Open http://127.0.0.1:8000/docs to try the endpoints. Use test credentials only. Register first, then log in and copy the access_token into the Swagger UI Authorize dialog. Clear the token from the dialog after logout.

| Method | Route | Purpose |
|---|---|---|
| POST | /register | Validate and hash password; create user |
| POST | /login | Verify credentials and issue session token |
| GET | /me | Return identity for a valid bearer token |
| POST | /logout | Revoke current token |

Registration and login accept JSON with username and password. Protected requests use the Authorization: Bearer header.

## Credential flow

```mermaid
sequenceDiagram
    participant C as Client
    participant A as FastAPI
    participant D as SQLite
    C->>A: Register with credentials
    A->>A: Validate and hash with Argon2id
    A->>D: Store username and salted hash
    C->>A: Login with credentials
    A->>D: Read password hash
    A->>A: Verify password and generate random token
    A->>D: Store SHA-256 token digest and expiry
    A-->>C: Return bearer token
    C->>A: GET /me with token
    A->>D: Check token digest and expiry
    A-->>C: Return identity
    C->>A: POST /logout with token
    A->>D: Delete session
```

Argon2id generates a random salt automatically. A dummy hash is used to reduce timing differences for unknown users. Tokens are opaque random values, not JWTs, and expire in 30 minutes. Only their SHA-256 digests are saved. There are no refresh tokens, passwords in URLs, or deliberately logged credentials. Parameterized SQLite queries protect against SQL injection.

The demo creates .auth-demo.sqlite3 in the working directory. Delete that database after stopping the server if you want to reset the demo. The AUTH_DEMO_DB environment variable can override its path.

## Limits

This is an educational example for a single local process. It uses a basic per-client throttle and local strength checks, but is not production ready. Before public deployment, add HTTPS, durable distributed rate limits, account recovery, MFA, account-level abuse controls, secure client token handling, monitoring, and registration screening against a compromised-password list. Configure strict request size limits and database permissions. Never expose this local demo directly to the internet or use real credentials.

## Tests

```bash
python -m unittest auth_demo.test_app -v
```

The tests use temporary SQLite databases and exercise registration, password storage, login, logout, expiration, malformed requests and throttling.
