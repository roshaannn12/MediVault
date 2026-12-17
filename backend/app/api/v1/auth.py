"""Authentication API v1 endpoints for registration, verification, CSRF, login, refresh, logout, and sessions."""
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.cookies import (
    clear_auth_cookies,
    clear_csrf_cookie,
    set_auth_cookies,
    set_csrf_cookie,
)
from app.core.csrf import generate_csrf_token, require_csrf_protection
from app.core.database import get_db
from app.core.dependencies import AuthContext, get_current_auth_context
from app.core.security import normalize_email
from app.schemas.auth import (
    ChangePasswordRequest,
    CsrfResponse,
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    MessageResponse,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    SessionInfo,
    SessionListResponse,
    UserPublicResponse,
    VerifyEmailRequest,
)
from app.services.auth_service import (
    AuthenticationFailedError,
    InvalidPasswordResetTokenError,
    InvalidVerificationTokenError,
    PasswordChangeError,
    RefreshTokenError,
    SessionNotFoundError,
    change_user_password,
    list_active_sessions,
    login_user,
    logout_all_sessions,
    logout_current_session,
    register_user,
    request_password_reset,
    resend_verification_email,
    reset_password_with_token,
    revoke_user_session,
    rotate_refresh_token,
    verify_email_token,
)
from app.services.email_service import EmailService, get_email_service
from app.services.rate_limiter import (
    RateLimiter,
    get_change_password_rate_limiter,
    get_forgot_password_rate_limiter,
    get_login_rate_limiter,
    get_resend_rate_limiter,
    get_reset_password_rate_limiter,
)

router = APIRouter(prefix="/auth", tags=["authentication"])

GENERIC_REGISTER_MESSAGE = (
    "If the provided email address is eligible for registration, "
    "a verification email will be sent shortly."
)
GENERIC_RESEND_MESSAGE = (
    "If an unverified account exists for this email address, "
    "a new verification email will be sent shortly."
)


@router.get(
    "/csrf",
    response_model=CsrfResponse,
    status_code=status.HTTP_200_OK,
)
def get_csrf_token(response: Response) -> CsrfResponse:
    """Bootstrap a signed double-submit CSRF cookie and return the token for request headers."""
    csrf_token = generate_csrf_token()
    set_csrf_cookie(response, csrf_token)
    return CsrfResponse(csrf_token=csrf_token)


@router.post(
    "/register",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def register(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
) -> MessageResponse:
    """Register a new MediVault user account and send an email verification link."""
    register_user(db=db, payload=payload, email_service=email_service)
    return MessageResponse(message=GENERIC_REGISTER_MESSAGE)


@router.post(
    "/verify-email",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
)
def verify_email(
    payload: VerifyEmailRequest,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Verify a user's email address using a single-use verification token."""
    try:
        verify_email_token(db=db, raw_token=payload.token)
    except InvalidVerificationTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return MessageResponse(message="Email address verified successfully.")


@router.post(
    "/resend-verification",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def resend_verification(
    payload: ResendVerificationRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
    rate_limiter: RateLimiter = Depends(get_resend_rate_limiter),
) -> MessageResponse:
    """Resend an email verification link for an eligible unverified account."""
    normalized_email = normalize_email(str(payload.email))
    client_ip = request.client.host if request.client else "unknown"

    email_limit = rate_limiter.check_and_consume(
        key=f"resend:email:{normalized_email}",
        max_requests=settings.RESEND_VERIFICATION_RATE_LIMIT_MAX_REQUESTS,
        window_seconds=settings.RESEND_VERIFICATION_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not email_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many verification requests. Please try again later.",
            headers={"Retry-After": str(email_limit.retry_after_seconds)},
        )

    ip_limit = rate_limiter.check_and_consume(
        key=f"resend:ip:{client_ip}",
        max_requests=settings.RESEND_VERIFICATION_RATE_LIMIT_MAX_REQUESTS * 5,
        window_seconds=settings.RESEND_VERIFICATION_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not ip_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many verification requests. Please try again later.",
            headers={"Retry-After": str(ip_limit.retry_after_seconds)},
        )

    resend_verification_email(
        db=db,
        email=normalized_email,
        email_service=email_service,
    )
    response.status_code = status.HTTP_202_ACCEPTED
    return MessageResponse(message=GENERIC_RESEND_MESSAGE)


@router.post(
    "/login",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf_protection)],
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    rate_limiter: RateLimiter = Depends(get_login_rate_limiter),
) -> LoginResponse:
    """Authenticate with email/password and set HttpOnly access and refresh cookies."""
    normalized_email = normalize_email(str(payload.email))
    client_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent")

    email_limit = rate_limiter.check_and_consume(
        key=f"login:email:{normalized_email}",
        max_requests=settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
        window_seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not email_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(email_limit.retry_after_seconds)},
        )

    ip_limit = rate_limiter.check_and_consume(
        key=f"login:ip:{client_ip}",
        max_requests=settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS * 5,
        window_seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not ip_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(ip_limit.retry_after_seconds)},
        )

    try:
        result = login_user(
            db=db,
            payload=payload,
            client_ip=client_ip,
            user_agent=user_agent,
        )
    except AuthenticationFailedError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.detail,
        ) from exc

    set_auth_cookies(
        response=response,
        access_token=result.access_token,
        refresh_token=result.refresh_token,
        session_expires_at=result.session_expires_at,
    )
    return LoginResponse(
        message="Signed in successfully.",
        user=UserPublicResponse.model_validate(result.user),
    )


@router.post(
    "/refresh",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf_protection)],
)
def refresh_tokens(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Rotate refresh token via HttpOnly cookie and issue a fresh access JWT cookie."""
    raw_refresh_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    try:
        result = rotate_refresh_token(
            db=db,
            raw_refresh_token=raw_refresh_token,
            client_ip=client_ip,
            user_agent=user_agent,
        )
    except RefreshTokenError as exc:
        error_response = JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"detail": exc.detail},
        )
        if exc.clear_cookies:
            clear_auth_cookies(error_response)
        return error_response  # type: ignore[return-value]

    set_auth_cookies(
        response=response,
        access_token=result.access_token,
        refresh_token=result.refresh_token,
        session_expires_at=result.session_expires_at,
    )
    return MessageResponse(message="Session refreshed successfully.")


@router.post(
    "/logout",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf_protection)],
)
def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke the current device session, invalidate its tokens, and clear auth + CSRF cookies."""
    logout_current_session(
        db=db,
        user_id=auth.user.id,
        session_id=auth.session.id,
        client_ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    clear_auth_cookies(response)
    clear_csrf_cookie(response)
    return MessageResponse(message="Signed out successfully.")


@router.post(
    "/logout-all",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf_protection)],
)
def logout_all(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke all active sessions belonging to the authenticated user and clear current cookies."""
    logout_all_sessions(
        db=db,
        user_id=auth.user.id,
        client_ip=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent"),
    )
    clear_auth_cookies(response)
    clear_csrf_cookie(response)
    return MessageResponse(message="Signed out from all sessions successfully.")


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    status_code=status.HTTP_200_OK,
)
def list_sessions(
    auth: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> SessionListResponse:
    """List active, non-expired sessions belonging to the authenticated user."""
    sessions = list_active_sessions(db=db, user_id=auth.user.id)
    return SessionListResponse(
        sessions=[
            SessionInfo(
                session_id=s.id,
                created_at=s.created_at,
                last_used_at=s.last_used_at,
                expires_at=s.expires_at,
                is_current=(s.id == auth.session.id),
                user_agent=s.user_agent,
            )
            for s in sessions
        ]
    )


@router.delete(
    "/sessions/{session_id}",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf_protection)],
)
def revoke_session(
    session_id: UUID,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
) -> MessageResponse:
    """Revoke a specific session owned by the authenticated user."""
    try:
        revoke_user_session(
            db=db,
            user_id=auth.user.id,
            target_session_id=session_id,
            client_ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
    except SessionNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc

    if session_id == auth.session.id:
        clear_auth_cookies(response)
        clear_csrf_cookie(response)

    return MessageResponse(message="Session revoked successfully.")


GENERIC_FORGOT_PASSWORD_MESSAGE = (
    "If an account exists for this email, password reset instructions will be sent."
)


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def forgot_password(
    payload: ForgotPasswordRequest,
    request: Request,
    db: Session = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
    rate_limiter: RateLimiter = Depends(get_forgot_password_rate_limiter),
) -> MessageResponse:
    """Request a password reset email without leaking account existence or status."""
    normalized_email = normalize_email(str(payload.email))
    client_ip = request.client.host if request.client else "unknown"

    email_limit = rate_limiter.check_and_consume(
        key=f"forgot:email:{normalized_email}",
        max_requests=settings.FORGOT_PASSWORD_RATE_LIMIT_MAX_REQUESTS,
        window_seconds=settings.FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not email_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset requests. Please try again later.",
            headers={"Retry-After": str(email_limit.retry_after_seconds)},
        )

    ip_limit = rate_limiter.check_and_consume(
        key=f"forgot:ip:{client_ip}",
        max_requests=settings.FORGOT_PASSWORD_RATE_LIMIT_MAX_REQUESTS * 5,
        window_seconds=settings.FORGOT_PASSWORD_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not ip_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset requests. Please try again later.",
            headers={"Retry-After": str(ip_limit.retry_after_seconds)},
        )

    request_password_reset(
        db=db,
        email=normalized_email,
        email_service=email_service,
        client_ip=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    return MessageResponse(message=GENERIC_FORGOT_PASSWORD_MESSAGE)


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
)
def reset_password(
    payload: ResetPasswordRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    rate_limiter: RateLimiter = Depends(get_reset_password_rate_limiter),
) -> MessageResponse:
    """Reset a user's password using a single-use PASSWORD_RESET token and revoke all sessions."""
    client_ip = request.client.host if request.client else "unknown"
    ip_limit = rate_limiter.check_and_consume(
        key=f"reset:ip:{client_ip}",
        max_requests=settings.RESET_PASSWORD_RATE_LIMIT_MAX_ATTEMPTS,
        window_seconds=settings.RESET_PASSWORD_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not ip_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password reset attempts. Please try again later.",
            headers={"Retry-After": str(ip_limit.retry_after_seconds)},
        )

    try:
        reset_password_with_token(
            db=db,
            raw_token=payload.token,
            new_password=payload.new_password,
            client_ip=client_ip,
            user_agent=request.headers.get("user-agent"),
        )
    except InvalidPasswordResetTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    clear_auth_cookies(response)
    clear_csrf_cookie(response)
    return MessageResponse(
        message="Password has been reset successfully. Please sign in with your new password."
    )


@router.post(
    "/change-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(require_csrf_protection)],
)
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth_context),
    db: Session = Depends(get_db),
    rate_limiter: RateLimiter = Depends(get_change_password_rate_limiter),
) -> MessageResponse:
    """Change the authenticated user's password and revoke all active sessions."""
    user_limit = rate_limiter.check_and_consume(
        key=f"change_pw:user:{auth.user.id}",
        max_requests=settings.CHANGE_PASSWORD_RATE_LIMIT_MAX_ATTEMPTS,
        window_seconds=settings.CHANGE_PASSWORD_RATE_LIMIT_WINDOW_SECONDS,
    )
    if not user_limit.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many password change attempts. Please try again later.",
            headers={"Retry-After": str(user_limit.retry_after_seconds)},
        )

    try:
        change_user_password(
            db=db,
            user_id=auth.user.id,
            current_password=payload.current_password,
            new_password=payload.new_password,
            client_ip=request.client.host if request.client else None,
            user_agent=request.headers.get("user-agent"),
        )
    except PasswordChangeError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.detail,
        ) from exc

    clear_auth_cookies(response)
    clear_csrf_cookie(response)
    return MessageResponse(
        message="Password changed successfully. Please sign in again."
    )
