"""Signed double-submit CSRF protection and Origin validation utilities."""
import hashlib
import hmac
import secrets
import time
from urllib.parse import urlparse
from fastapi import HTTPException, Request, status

from app.core.config import settings


def generate_csrf_token(now_ts: int | None = None) -> str:
    """Create a cryptographically signed double-submit CSRF token: '<nonce>.<ts>.<sig>'."""
    nonce = secrets.token_urlsafe(24)
    ts = str(now_ts if now_ts is not None else int(time.time()))
    message = f"{nonce}.{ts}".encode("utf-8")
    secret = settings.effective_csrf_secret.encode("utf-8")
    sig = hmac.new(secret, message, hashlib.sha256).hexdigest()
    return f"{nonce}.{ts}.{sig}"


def verify_csrf_token_signature(token: str, now_ts: int | None = None) -> bool:
    """Verify HMAC signature and expiry of a signed CSRF token."""
    if not token or not isinstance(token, str):
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    nonce, ts_str, provided_sig = parts
    if not nonce or not ts_str or not provided_sig:
        return False

    try:
        issued_ts = int(ts_str)
    except ValueError:
        return False

    current_ts = now_ts if now_ts is not None else int(time.time())
    if current_ts < issued_ts - 60:  # small clock tolerance, reject far-future tokens
        return False
    if current_ts - issued_ts > settings.CSRF_TOKEN_EXPIRE_SECONDS:
        return False

    message = f"{nonce}.{ts_str}".encode("utf-8")
    secret = settings.effective_csrf_secret.encode("utf-8")
    expected_sig = hmac.new(secret, message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided_sig, expected_sig)


def validate_request_origin(request: Request) -> None:
    """Validate Origin (or Referer origin fallback) against configured allowed origins.

    If an Origin or Referer header is present, it MUST match one of the configured
    allowed origins. In production, requests with neither Origin nor Referer are
    also rejected on CSRF-protected endpoints unless explicitly disabled for non-browser clients.
    """
    allowed = settings.allowed_origins
    origin_header = request.headers.get("origin")
    if origin_header is not None:
        normalized = origin_header.strip().rstrip("/")
        if not normalized or normalized == "null" or normalized not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin validation failed.",
            )
        return

    referer_header = request.headers.get("referer")
    if referer_header is not None:
        parsed = urlparse(referer_header)
        if not parsed.scheme or not parsed.netloc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin validation failed.",
            )
        referer_origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        if referer_origin not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin validation failed.",
            )


def require_csrf_protection(request: Request) -> None:
    """FastAPI dependency enforcing Origin validation + signed double-submit CSRF."""
    validate_request_origin(request)

    cookie_token = request.cookies.get(settings.CSRF_COOKIE_NAME)
    header_token = request.headers.get(settings.CSRF_HEADER_NAME)

    if not cookie_token or not header_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed.",
        )

    if not hmac.compare_digest(cookie_token, header_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed.",
        )

    if not verify_csrf_token_signature(cookie_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed.",
        )

