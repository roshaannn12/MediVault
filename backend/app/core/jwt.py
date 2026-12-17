"""JWT access token generation and strict validation utilities."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4
import jwt
from jwt import InvalidTokenError

from app.core.config import settings


class InvalidAccessTokenError(Exception):
    """Raised when an access JWT is missing, malformed, expired, or invalid."""


@dataclass(frozen=True)
class AccessTokenClaims:
    """Validated claims extracted from an access JWT."""

    user_id: UUID
    session_id: UUID
    jti: UUID
    token_type: str
    issued_at: datetime
    expires_at: datetime


def create_access_token(
    user_id: UUID,
    session_id: UUID,
    now: datetime | None = None,
) -> str:
    """Issue a short-lived signed access JWT containing identity and session references only."""
    issued_at = now or datetime.now(timezone.utc)
    expires_at = issued_at + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    payload = {
        "sub": str(user_id),
        "sid": str(session_id),
        "type": "access",
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
        "jti": str(uuid4()),
        "iss": settings.JWT_ISSUER,
        "aud": settings.JWT_AUDIENCE,
    }
    return jwt.encode(
        payload,
        settings.effective_jwt_secret,
        algorithm=settings.JWT_ALGORITHM,
    )


def decode_access_token(token: str) -> AccessTokenClaims:
    """Decode and strictly validate an access JWT.

    Verifies pinned algorithm, signature, issuer, audience, expiry, required claims,
    and token type ('access'). Rejects 'none' and any unexpected algorithm.
    """
    if not token:
        raise InvalidAccessTokenError("Invalid or expired authentication credentials.")

    try:
        header = jwt.get_unverified_header(token)
        alg = header.get("alg")
        if alg != settings.JWT_ALGORITHM:
            raise InvalidAccessTokenError("Invalid or expired authentication credentials.")

        payload = jwt.decode(
            token,
            settings.effective_jwt_secret,
            algorithms=[settings.JWT_ALGORITHM],
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            options={
                "require": ["sub", "sid", "type", "iat", "exp", "jti", "iss", "aud"],
            },
        )
    except InvalidTokenError as exc:
        raise InvalidAccessTokenError("Invalid or expired authentication credentials.") from exc

    if payload.get("type") != "access":
        raise InvalidAccessTokenError("Invalid or expired authentication credentials.")

    try:
        user_id = UUID(str(payload["sub"]))
        session_id = UUID(str(payload["sid"]))
        jti = UUID(str(payload["jti"]))
        iat = datetime.fromtimestamp(int(payload["iat"]), tz=timezone.utc)
        exp = datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc)
    except (ValueError, TypeError, KeyError) as exc:
        raise InvalidAccessTokenError("Invalid or expired authentication credentials.") from exc

    return AccessTokenClaims(
        user_id=user_id,
        session_id=session_id,
        jti=jti,
        token_type="access",
        issued_at=iat,
        expires_at=exp,
    )

