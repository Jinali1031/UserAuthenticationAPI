# User Authentication API

A RESTful User Authentication API built with Python, FastAPI, SQLAlchemy, Argon2, and JWT—featuring short-lived access tokens, rotating opaque refresh tokens, and token revocation on logout.

## Features

- User registration and login (`POST /auth/register`, `POST /auth/login`)
- Secure password hashing with Argon2 (`pwdlib`)
- Short-lived JWT access tokens (`ACCESS_TOKEN_EXPIRE_MINUTES=30` by default)
- Long-lived opaque refresh tokens (7-day expiry) stored as SHA-256 hashes
- Atomic refresh token rotation (`POST /auth/refresh`) that revokes the used token and prevents reuse
- Logout endpoint (`POST /auth/logout`) that revokes the submitted refresh token
- Protected user profile endpoint (`GET /auth/me`)
- Email validation (`EmailStr` / `email-validator`) and duplicate email prevention (`409 Conflict`)
- Inactive account protection on login, `/auth/me`, and `/auth/refresh` (with token revocation on refresh)
- SQLAlchemy 2 ORM with SQLite
- Automated API test suite using Pytest (17 passing tests)

## Tech Stack

- Python 3.11
- FastAPI
- SQLAlchemy
- SQLite
- Pydantic v2 & Pydantic Settings
- PyJWT
- pwdlib (Argon2)
- Uvicorn
- Pytest & HTTPX

## Project Structure

```text
UserAuthenticationAPI/
├── app/
│   ├── core/
│   │   ├── __init__.py
│   │   ├── config.py
│   │   └── security.py
│   ├── db/
│   │   ├── __init__.py
│   │   ├── base.py
│   │   └── session.py
│   ├── models/
│   │   ├── __init__.py
│   │   ├── refresh_token.py
│   │   └── user.py
│   ├── routes/
│   │   ├── __init__.py
│   │   └── auth.py
│   ├── schemas/
│   │   ├── __init__.py
│   │   └── user.py
│   ├── services/
│   │   ├── __init__.py
│   │   └── auth_service.py
│   ├── __init__.py
│   └── main.py
├── tests/
│   ├── __init__.py
│   ├── conftest.py
│   └── test_auth.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Installation & Setup (Windows PowerShell)

### 1. Clone the repository

```powershell
git clone https://github.com/Jinali1031/UserAuthenticationAPI.git
cd UserAuthenticationAPI
```

### 2. Create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
pip install -r requirements.txt
```

### 4. Configure environment variables

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

`.env.example` contains the required configuration keys:

```env
APP_NAME=User Authentication API
DATABASE_URL=sqlite:///./auth.db
JWT_SECRET_KEY=replace-with-your-own-secret
JWT_ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30
```

Generate a strong random `JWT_SECRET_KEY`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Replace `replace-with-your-own-secret` in `.env` with the generated secret. Never commit `.env` or share secrets publicly.

### 5. Start the application

```powershell
uvicorn app.main:app --reload
```

Interactive Swagger UI documentation will be available at:

- http://127.0.0.1:8000/docs

## API Endpoints

| Method | Endpoint | Auth Required | Description |
|---|---|---|---|
| `GET` | `/` | No | Health check message |
| `POST` | `/auth/register` | No | Register a new user |
| `POST` | `/auth/login` | No | Authenticate user and return access + refresh tokens |
| `POST` | `/auth/refresh` | Refresh token | Validate and rotate refresh token, returning a new token pair |
| `POST` | `/auth/logout` | Refresh token | Revoke the submitted refresh token |
| `GET` | `/auth/me` | Bearer JWT | Get the authenticated user's profile |

### Example Requests & Responses (Dummy Tokens)

#### `POST /auth/register`

Request:
```json
{
  "email": "user@example.com",
  "password": "StrongPassword123"
}
```

Response (`201 Created`):
```json
{
  "id": 1,
  "email": "user@example.com",
  "is_active": true,
  "created_at": "2026-12-08T12:00:00Z"
}
```

#### `POST /auth/login`

Request:
```json
{
  "email": "user@example.com",
  "password": "StrongPassword123"
}
```

Response (`200 OK`):
```json
{
  "access_token": "example.jwt.access.token",
  "refresh_token": "example-opaque-refresh-token",
  "token_type": "bearer"
}
```

#### `POST /auth/refresh`

Request:
```json
{
  "refresh_token": "example-opaque-refresh-token"
}
```

Response (`200 OK`):
```json
{
  "access_token": "new.jwt.access.token",
  "refresh_token": "new-opaque-refresh-token",
  "token_type": "bearer"
}
```

Reusing the old refresh token returns `401 Unauthorized`:
```json
{
  "detail": "Invalid or expired refresh token"
}
```

#### `POST /auth/logout`

Request:
```json
{
  "refresh_token": "new-opaque-refresh-token"
}
```

Response (`200 OK`):
```json
{
  "message": "Successfully logged out"
}
```

#### `GET /auth/me`

Header:
```text
Authorization: Bearer example.jwt.access.token
```

Response (`200 OK`):
```json
{
  "id": 1,
  "email": "user@example.com",
  "is_active": true,
  "created_at": "2026-12-08T12:00:00Z"
}
```

## Refresh Token & Security Behavior

- **7-Day Expiry:** Refresh tokens expire 7 days after creation (`REFRESH_TOKEN_EXPIRE_DAYS = 7`).
- **SHA-256 Hash Storage:** Refresh tokens are cryptographically random opaque strings (`secrets.token_urlsafe(48)`). Only their SHA-256 hash (`token_hash`) is stored in the `refresh_tokens` table—never the raw token.
- **Token Rotation:** Each successful `POST /auth/refresh` atomically marks the submitted token as revoked (`revoked_at`) via a conditional `UPDATE` (`revoked_at IS NULL AND expires_at > now`) and inserts a new refresh token in the same database transaction.
- **Reuse Prevention:** Once rotated or logged out, an old refresh token cannot be used again and returns `401 Unauthorized`.
- **Inactive User Protection:** If an inactive user submits an otherwise valid refresh token to `POST /auth/refresh`, the token's revocation is persisted and `401 Unauthorized` is returned with no replacement token issued.
- **Logout Behavior:** `POST /auth/logout` revokes the submitted refresh token so no new access tokens can be obtained with it. Already-issued access JWTs remain valid until their configured expiration (`30` minutes by default).
- **Concurrency Note:** Automated tests verify sequential reuse rejection on an in-memory SQLite database. The conditional `UPDATE` is designed to prevent double-rotation under concurrent requests; for production concurrency guarantees, deploy with a transactional database such as PostgreSQL.
- **Secret Hygiene:** Passwords are hashed with Argon2 (`hashed_password` is excluded from all API responses), and `.env` is excluded from Git via `.gitignore`.

## Run Automated Tests

Run the Pytest suite from the project root in PowerShell:

```powershell
pytest -v
```

Current test status: **17 passed** (covering registration, duplicate email rejection, invalid email/short password validation, login, wrong-password rejection, protected `/auth/me` access/inactive protection, refresh token issuance, token rotation, reuse prevention, invalid/expired/inactive-user refresh rejection, and logout revocation).

## Author

Jinali
