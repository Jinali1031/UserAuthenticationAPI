
# User Authentication API

A RESTful User Authentication API built with Python, FastAPI, SQLAlchemy, and JWT.

## Features

- User registration and login
- Secure password hashing using Argon2
- JWT access token generation and validation
- Protected user profile endpoint
- Email validation
- Duplicate email prevention
- Inactive account protection
- SQLAlchemy ORM with SQLite
- Automated API tests using Pytest

## Tech Stack

- Python 3.11
- FastAPI
- SQLAlchemy
- SQLite
- Pydantic v2
- PyJWT
- pwdlib (Argon2)
- Pytest
- HTTPX

## Project Structure

```text
UserAuthenticationAPI/
├── app/
│   ├── core/
│   │   ├── config.py
│   │   └── security.py
│   ├── db/
│   │   ├── base.py
│   │   └── session.py
│   ├── models/
│   │   └── user.py
│   ├── schemas/
│   │   └── user.py
│   ├── services/
│   │   └── auth_service.py
│   ├── routes/
│   │   └── auth.py
│   └── main.py
├── tests/
│   ├── conftest.py
│   └── test_auth.py
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/UserAuthenticationAPI.git
cd UserAuthenticationAPI
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

Generate a secure JWT secret:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Place the generated secret in `.env`.

### 5. Start the application

```bash
uvicorn app.main:app --reload
```

## API Documentation

After starting the server, visit:

http://127.0.0.1:8000/docs

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | /auth/register | Register a new user |
| POST | /auth/login | Authenticate user and generate JWT |
| GET | /auth/me | Get authenticated user profile |

## Run Tests

```bash
pytest -v
```

## Security

- Passwords are hashed using Argon2.
- JWT tokens are signed using a secret environment variable.
- Access tokens expire after a configurable period.
- Protected routes validate JWT signatures and expiration.
- Password hashes are excluded from API responses.
- Environment secrets are excluded from Git.

## Author

Python Backend Developer
