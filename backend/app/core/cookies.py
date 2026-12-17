"""Environment-aware secure cookie helpers for authentication and CSRF cookies."""
from datetime import datetime, timezone
from fastapi import Response

from app.core.config import settings


def set_auth_cookies(
    response: Response,
    access_token: str,
    refresh_token: str,
    session_expires_at: datetime | None = None,
) -> None:
    """Attach HttpOnly access and refresh authentication cookies to a response."""
    default_refresh_max_age = settings.SESSION_LIFETIME_DAYS * 24 * 60 * 60
    if session_expires_at is not None:
        remaining = int((session_expires_at - datetime.now(timezone.utc)).total_seconds())
        refresh_max_age = max(1, min(default_refresh_max_age, remaining))
    else:
        refresh_max_age = default_refresh_max_age

    response.set_cookie(
        key=settings.ACCESS_COOKIE_NAME,
        value=access_token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path=settings.ACCESS_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
    )
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=refresh_max_age,
        path=settings.REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
    )


def clear_auth_cookies(response: Response) -> None:
    """Delete authentication cookies using matching path and flags."""
    response.delete_cookie(
        key=settings.ACCESS_COOKIE_NAME,
        path=settings.ACCESS_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
    )
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=settings.REFRESH_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
    )


def set_csrf_cookie(response: Response, csrf_token: str) -> None:
    """Set the signed CSRF cookie for double-submit CSRF protection."""
    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=settings.CSRF_TOKEN_EXPIRE_SECONDS,
        path=settings.CSRF_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
    )


def clear_csrf_cookie(response: Response) -> None:
    """Delete the CSRF cookie using matching path and flags."""
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path=settings.CSRF_COOKIE_PATH,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.COOKIE_SAMESITE,
    )
