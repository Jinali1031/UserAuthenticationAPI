from datetime import datetime, timedelta, timezone

import jwt
from pwdlib import PasswordHash
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import generate_refresh_token, hash_refresh_token
from app.models.refresh_token import RefreshToken
from app.models.user import User

password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    """Hash a plain-text password using Argon2."""
    return password_hash.hash(password)


def verify_password(
    plain_password: str,
    hashed_password: str,
) -> bool:
    """Verify a password against its stored hash."""
    return password_hash.verify(
        plain_password,
        hashed_password,
    )


def create_access_token(subject: str) -> str:
    """Create a signed JWT access token."""
    now = datetime.now(timezone.utc)
    expire = now + timedelta(
        minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    payload = {
        "sub": subject,
        "iat": now,
        "exp": expire,
        "type": "access",
    }
    return jwt.encode(
        payload,
        settings.JWT_SECRET_KEY,
        algorithm=settings.JWT_ALGORITHM,
    )


def decode_access_token(token: str) -> dict:
    """Decode and validate a JWT access token."""
    payload = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Invalid token type")
    if not payload.get("sub"):
        raise jwt.InvalidTokenError("Missing token subject")
    return payload


REFRESH_TOKEN_EXPIRE_DAYS = 7


def _add_refresh_token(db: Session, user_id: int) -> str:
    """Add a refresh token record without committing."""
    token = generate_refresh_token()
    expires_at = datetime.now(timezone.utc) + timedelta(
        days=REFRESH_TOKEN_EXPIRE_DAYS
    )
    db.add(
        RefreshToken(
            user_id=user_id,
            token_hash=hash_refresh_token(token),
            expires_at=expires_at,
        )
    )
    return token


def create_refresh_token(db: Session, user_id: int) -> str:
    """Generate a refresh token and store its hash."""
    token = _add_refresh_token(db, user_id)
    db.commit()
    return token


def validate_refresh_token(db: Session, token: str) -> RefreshToken | None:
    """Find a valid, non-revoked, non-expired refresh token."""
    token_hash = hash_refresh_token(token)
    db_token = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == token_hash
        )
    )
    if db_token is None:
        return None

    now = datetime.now(timezone.utc)
    expires_at = db_token.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if db_token.revoked_at is not None or expires_at <= now:
        return None

    return db_token


def revoke_refresh_token(db: Session, token: str) -> bool:
    """Revoke a refresh token if it is currently valid."""
    db_token = validate_refresh_token(db, token)
    if db_token is None:
        return False

    db_token.revoked_at = datetime.now(timezone.utc)
    db.commit()
    return True


def rotate_refresh_token(
    db: Session,
    token: str,
) -> tuple[User, str] | None:
    """Atomically revoke an old refresh token and issue a replacement."""
    token_hash = hash_refresh_token(token)
    now = datetime.now(timezone.utc)
    try:
        old_token = db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == token_hash
            )
        )
        if old_token is None:
            return None

        result = db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.id == old_token.id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > now,
            )
            .values(revoked_at=now)
            .execution_options(synchronize_session=False)
        )
        # Only one concurrent request can successfully revoke this token.
        if result.rowcount != 1:
            db.rollback()
            return None

        user = db.get(User, old_token.user_id)
        if user is None or not user.is_active:
            db.commit()
            return None

        new_token = _add_refresh_token(db, user.id)
        db.commit()
        return user, new_token
    except Exception:
        db.rollback()
        raise
