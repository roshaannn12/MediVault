"""Reusable FastAPI authentication dependencies for cookie-authenticated endpoints."""
from dataclasses import dataclass
from datetime import datetime, timezone
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.jwt import AccessTokenClaims, InvalidAccessTokenError, decode_access_token
from app.core.csrf import require_csrf_protection
from app.models.session import UserSession
from app.models.user import User
from app.services.auth_guards import AccountAccessError, ensure_user_can_authenticate


@dataclass(frozen=True)
class AuthContext:
    """Authenticated principal + active database session context."""

    user: User
    session: UserSession
    claims: AccessTokenClaims


def get_current_auth_context(
    request: Request,
    db: Session = Depends(get_db),
) -> AuthContext:
    """Validate access JWT cookie, active database session, and user eligibility.

    Immediate session revocation is enforced via database lookup on UserSession
    regardless of remaining JWT lifetime.
    """
    raw_access_token = request.cookies.get(settings.ACCESS_COOKIE_NAME)
    if not raw_access_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    try:
        claims = decode_access_token(raw_access_token)
    except InvalidAccessTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    now = datetime.now(timezone.utc)
    session = db.scalar(
        select(UserSession).where(
            UserSession.id == claims.session_id,
            UserSession.user_id == claims.user_id,
        )
    )
    if session is None or session.revoked_at is not None or session.expires_at <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is invalid or expired.",
        )

    user = db.scalar(select(User).where(User.id == claims.user_id))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    try:
        ensure_user_can_authenticate(user)
    except AccountAccessError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.detail,
        ) from exc

    return AuthContext(user=user, session=session, claims=claims)


def get_current_user(auth: AuthContext = Depends(get_current_auth_context)) -> User:
    """FastAPI dependency returning the authenticated, verified, active User."""
    return auth.user


def get_current_session(auth: AuthContext = Depends(get_current_auth_context)) -> UserSession:
    """FastAPI dependency returning the authenticated active UserSession."""
    return auth.session


def require_authenticated_csrf_user(
    user: User = Depends(get_current_user),
    _: None = Depends(require_csrf_protection),
) -> User:
    """FastAPI dependency for state-changing protected API routes: enforces auth + CSRF."""
    return user

