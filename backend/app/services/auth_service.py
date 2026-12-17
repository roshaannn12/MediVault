"""Business logic for registration, email verification, login, and refresh rotation."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
from uuid import UUID
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.jwt import create_access_token
from app.core.security import (
    generate_opaque_token,
    hash_password,
    hash_token,
    normalize_email,
    verify_password,
)
from app.models.audit import AuditLog
from app.models.auth_token import AuthToken
from app.models.enums import AccountStatus, AuditActorType, AuditOutcome, AuthTokenPurpose
from app.models.refresh_token import RefreshToken
from app.models.session import UserSession
from app.models.user import User
from app.schemas.auth import LoginRequest, RegisterRequest
from app.services.email_service import EmailDeliveryError, EmailService

logger = logging.getLogger(__name__)

# Pre-computed Argon2id hash used to keep unknown-email login timing balanced.
_DUMMY_PASSWORD_HASH = hash_password("MediVault-Dummy-Timing-Protection-2026!")


class InvalidVerificationTokenError(Exception):
    """Raised when an email verification token is invalid, expired, or unusable."""


class AuthenticationFailedError(Exception):
    """Raised when login fails due to invalid credentials or ineligible account."""

    def __init__(self, detail: str, status_code: int = 401) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


class RefreshTokenError(Exception):
    """Raised when refresh token rotation fails or reuse is detected."""

    def __init__(self, detail: str, clear_cookies: bool = True) -> None:
        super().__init__(detail)
        self.detail = detail
        self.clear_cookies = clear_cookies


class SessionNotFoundError(Exception):
    """Raised when a target session does not exist or is not owned by the user."""


class InvalidPasswordResetTokenError(Exception):
    """Raised when a password reset token is invalid, expired, or ineligible."""


class PasswordChangeError(Exception):
    """Raised when password change fails validation or authentication checks."""

    def __init__(self, detail: str, status_code: int = 400) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


@dataclass(frozen=True)
class LoginResult:
    user: User
    access_token: str
    refresh_token: str
    session_expires_at: datetime


@dataclass(frozen=True)
class RefreshResult:
    access_token: str
    refresh_token: str
    session_expires_at: datetime


def _parse_inet_ip(raw_ip: str | None) -> str | None:
    """Validate an IPv4/IPv6 string for PostgreSQL INET columns, returning None if invalid."""
    if not raw_ip:
        return None
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


def _truncate_user_agent(user_agent: str | None, max_len: int = 512) -> str | None:
    if not user_agent:
        return None
    return user_agent[:max_len]


def _record_auth_audit(
    db: Session,
    *,
    action: str,
    outcome: AuditOutcome,
    resource_type: str,
    user_id: UUID | None = None,
    resource_id: UUID | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
    reason: str | None = None,
    details: dict | None = None,
) -> None:
    db.add(
        AuditLog(
            actor_type=AuditActorType.USER,
            user_id=user_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            ip_address=_parse_inet_ip(ip_address),
            user_agent=_truncate_user_agent(user_agent),
            reason=reason,
            details=details or {},
        )
    )


def _deliver_verification_email_safely(
    email_service: EmailService,
    to_email: str,
    display_name: str,
    raw_token: str,
    user_id: object,
) -> None:
    """Send verification email without failing the caller if delivery fails."""
    verification_url = settings.build_verification_url(raw_token)
    try:
        email_service.send_verification_email(
            to_email=to_email,
            display_name=display_name,
            verification_url=verification_url,
        )
    except EmailDeliveryError:
        # Never log tokens or verification URLs.
        logger.warning(
            "Verification email delivery failed for user_id=%s.",
            user_id,
        )


def register_user(
    db: Session,
    payload: RegisterRequest,
    email_service: EmailService,
) -> None:
    """Register a new unverified user and issue an email verification token atomically."""
    normalized_email = normalize_email(str(payload.email))
    display_name = payload.display_name

    existing_user_id = db.scalar(
        select(User.id).where(func.lower(User.email) == normalized_email)
    )
    if existing_user_id is not None:
        return

    hashed_pw = hash_password(payload.password)
    raw_token = generate_opaque_token()
    token_digest = hash_token(raw_token)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS)

    user = User(
        email=normalized_email,
        hashed_password=hashed_pw,
        full_name=display_name,
        display_name=display_name,
        status=AccountStatus.PENDING_VERIFICATION,
        email_verified_at=None,
    )

    try:
        db.add(user)
        db.flush()

        auth_token = AuthToken(
            user_id=user.id,
            token_hash=token_digest,
            purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
            target_email=normalized_email,
            created_at=now,
            expires_at=expires_at,
        )
        db.add(auth_token)
        db.commit()
    except IntegrityError:
        db.rollback()
        return

    _deliver_verification_email_safely(
        email_service=email_service,
        to_email=normalized_email,
        display_name=display_name,
        raw_token=raw_token,
        user_id=user.id,
    )


def verify_email_token(db: Session, raw_token: str) -> None:
    """Verify an email address using a single-use opaque EMAIL_VERIFICATION token."""
    token_digest = hash_token(raw_token)
    now = datetime.now(timezone.utc)

    token_record = db.scalar(
        select(AuthToken)
        .where(AuthToken.token_hash == token_digest)
        .with_for_update()
    )
    if token_record is None:
        raise InvalidVerificationTokenError("Invalid or expired verification token.")

    if token_record.purpose != AuthTokenPurpose.EMAIL_VERIFICATION:
        raise InvalidVerificationTokenError("Invalid or expired verification token.")

    if token_record.consumed_at is not None or token_record.revoked_at is not None:
        raise InvalidVerificationTokenError("Invalid or expired verification token.")

    if token_record.expires_at <= now:
        raise InvalidVerificationTokenError("Invalid or expired verification token.")

    user = db.scalar(
        select(User).where(User.id == token_record.user_id).with_for_update()
    )
    if user is None or user.deleted_at is not None:
        raise InvalidVerificationTokenError("Invalid or expired verification token.")

    if user.status != AccountStatus.PENDING_VERIFICATION:
        raise InvalidVerificationTokenError("Invalid or expired verification token.")

    if (
        token_record.target_email is None
        or normalize_email(token_record.target_email) != normalize_email(user.email)
    ):
        raise InvalidVerificationTokenError("Invalid or expired verification token.")

    token_record.consumed_at = now
    user.email_verified_at = now
    user.status = AccountStatus.ACTIVE

    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == AuthTokenPurpose.EMAIL_VERIFICATION,
            AuthToken.id != token_record.id,
            AuthToken.consumed_at.is_(None),
            AuthToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    db.commit()


def resend_verification_email(
    db: Session,
    email: str,
    email_service: EmailService,
) -> None:
    """Issue a fresh verification token for an eligible unverified user."""
    normalized_email = normalize_email(email)
    user = db.scalar(
        select(User).where(func.lower(User.email) == normalized_email)
    )
    if (
        user is None
        or user.deleted_at is not None
        or user.status != AccountStatus.PENDING_VERIFICATION
        or user.email_verified_at is not None
    ):
        return

    now = datetime.now(timezone.utc)
    raw_token = generate_opaque_token()
    token_digest = hash_token(raw_token)
    expires_at = now + timedelta(hours=settings.EMAIL_VERIFICATION_TOKEN_EXPIRE_HOURS)

    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == AuthTokenPurpose.EMAIL_VERIFICATION,
            AuthToken.consumed_at.is_(None),
            AuthToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    new_token = AuthToken(
        user_id=user.id,
        token_hash=token_digest,
        purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
        target_email=normalized_email,
        created_at=now,
        expires_at=expires_at,
    )
    db.add(new_token)
    db.commit()

    _deliver_verification_email_safely(
        email_service=email_service,
        to_email=normalized_email,
        display_name=user.display_name,
        raw_token=raw_token,
        user_id=user.id,
    )


def login_user(
    db: Session,
    payload: LoginRequest,
    client_ip: str | None,
    user_agent: str | None,
) -> LoginResult:
    """Authenticate a user, create a 30-day UserSession, and issue access + refresh tokens."""
    normalized_email = normalize_email(str(payload.email))
    user = db.scalar(select(User).where(func.lower(User.email) == normalized_email))

    candidate_hash = user.hashed_password if user is not None else _DUMMY_PASSWORD_HASH
    password_ok = verify_password(payload.password, candidate_hash)

    if user is None or not password_ok or user.deleted_at is not None:
        _record_auth_audit(
            db,
            action="auth.login",
            outcome=AuditOutcome.FAILURE,
            resource_type="user",
            user_id=user.id if user is not None else None,
            ip_address=client_ip,
            user_agent=user_agent,
            reason="invalid_credentials",
        )
        db.commit()
        raise AuthenticationFailedError("Invalid email or password.", status_code=401)

    if user.email_verified_at is None or user.status == AccountStatus.PENDING_VERIFICATION:
        _record_auth_audit(
            db,
            action="auth.login",
            outcome=AuditOutcome.DENIED,
            resource_type="user",
            user_id=user.id,
            ip_address=client_ip,
            user_agent=user_agent,
            reason="email_not_verified",
        )
        db.commit()
        raise AuthenticationFailedError(
            "Email verification is required before signing in.",
            status_code=403,
        )

    if user.status != AccountStatus.ACTIVE:
        _record_auth_audit(
            db,
            action="auth.login",
            outcome=AuditOutcome.DENIED,
            resource_type="user",
            user_id=user.id,
            ip_address=client_ip,
            user_agent=user_agent,
            reason="account_inactive",
        )
        db.commit()
        raise AuthenticationFailedError("Account is not eligible to sign in.", status_code=403)

    now = datetime.now(timezone.utc)
    session_expires_at = now + timedelta(days=settings.SESSION_LIFETIME_DAYS)

    session = UserSession(
        user_id=user.id,
        created_at=now,
        last_used_at=now,
        expires_at=session_expires_at,
        ip_address=_parse_inet_ip(client_ip),
        user_agent=user_agent,
    )
    db.add(session)
    db.flush()

    raw_refresh_token = generate_opaque_token(32)
    refresh_digest = hash_token(raw_refresh_token)
    refresh_token = RefreshToken(
        session_id=session.id,
        token_hash=refresh_digest,
        issued_at=now,
        expires_at=session_expires_at,
    )
    db.add(refresh_token)

    _record_auth_audit(
        db,
        action="auth.login",
        outcome=AuditOutcome.SUCCESS,
        resource_type="user_session",
        user_id=user.id,
        resource_id=session.id,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    db.commit()

    access_jwt = create_access_token(user_id=user.id, session_id=session.id, now=now)
    return LoginResult(
        user=user,
        access_token=access_jwt,
        refresh_token=raw_refresh_token,
        session_expires_at=session_expires_at,
    )


def rotate_refresh_token(
    db: Session,
    raw_refresh_token: str | None,
    client_ip: str | None,
    user_agent: str | None,
) -> RefreshResult:
    """Atomically rotate a refresh token with reuse detection and session enforcement."""
    if not raw_refresh_token:
        raise RefreshTokenError("Authentication required.", clear_cookies=True)

    token_digest = hash_token(raw_refresh_token)
    now = datetime.now(timezone.utc)

    token_record = db.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_digest)
        .with_for_update()
    )
    if token_record is None:
        raise RefreshTokenError("Invalid or expired refresh token.", clear_cookies=True)

    session_record = db.scalar(
        select(UserSession)
        .where(UserSession.id == token_record.session_id)
        .with_for_update()
    )
    if session_record is None:
        raise RefreshTokenError("Invalid or expired refresh token.", clear_cookies=True)

    # Reuse detection: previously consumed token presented again -> potential theft.
    if token_record.consumed_at is not None:
        if session_record.revoked_at is None:
            session_record.revoked_at = now
            session_record.revoke_reason = "refresh_token_reuse_detected"

        db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.session_id == session_record.id,
                RefreshToken.consumed_at.is_(None),
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

        _record_auth_audit(
            db,
            action="auth.refresh_token_reuse_detected",
            outcome=AuditOutcome.DENIED,
            resource_type="user_session",
            user_id=session_record.user_id,
            resource_id=session_record.id,
            ip_address=client_ip,
            user_agent=user_agent,
            reason="Previously consumed refresh token presented; session revoked.",
            details={"reused_token_id": str(token_record.id)},
        )
        db.commit()
        raise RefreshTokenError(
            "Session invalidated. Please sign in again.",
            clear_cookies=True,
        )

    if token_record.revoked_at is not None or token_record.expires_at <= now:
        raise RefreshTokenError("Invalid or expired refresh token.", clear_cookies=True)

    if session_record.revoked_at is not None or session_record.expires_at <= now:
        raise RefreshTokenError("Invalid or expired session.", clear_cookies=True)

    user = db.scalar(select(User).where(User.id == session_record.user_id))
    if (
        user is None
        or user.deleted_at is not None
        or user.email_verified_at is None
        or user.status != AccountStatus.ACTIVE
    ):
        raise RefreshTokenError("Account is not eligible to refresh session.", clear_cookies=True)

    # Issue new opaque refresh token bounded by absolute session expiry.
    new_raw_refresh = generate_opaque_token(32)
    new_digest = hash_token(new_raw_refresh)
    new_token = RefreshToken(
        session_id=session_record.id,
        token_hash=new_digest,
        issued_at=now,
        expires_at=session_record.expires_at,
    )
    db.add(new_token)
    db.flush()

    token_record.consumed_at = now
    token_record.replaced_by_token_id = new_token.id
    session_record.last_used_at = now
    db.commit()

    new_access_jwt = create_access_token(
        user_id=user.id,
        session_id=session_record.id,
        now=now,
    )
    return RefreshResult(
        access_token=new_access_jwt,
        refresh_token=new_raw_refresh,
        session_expires_at=session_record.expires_at,
    )


def _revoke_session_tokens(db: Session, session_ids: list[UUID], now: datetime) -> None:
    """Revoke all unconsumed, unrevoked refresh tokens for the given session IDs."""
    if not session_ids:
        return
    db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.session_id.in_(session_ids),
            RefreshToken.consumed_at.is_(None),
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )


def _revoke_all_user_sessions(
    db: Session,
    *,
    user_id: UUID,
    now: datetime,
    reason: str,
) -> list[UUID]:
    """Lock and revoke all active sessions and outstanding refresh tokens for user_id."""
    active_sessions = db.scalars(
        select(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
        )
        .order_by(UserSession.id)
        .with_for_update()
    ).all()

    revoked_ids: list[UUID] = []
    for sess in active_sessions:
        sess.revoked_at = now
        sess.revoke_reason = reason
        revoked_ids.append(sess.id)

    _revoke_session_tokens(db, revoked_ids, now)
    return revoked_ids


def _deliver_password_reset_email_safely(
    email_service: EmailService,
    to_email: str,
    display_name: str,
    raw_token: str,
    user_id: object,
) -> None:
    """Deliver a password reset email without exposing errors or raw tokens."""
    reset_url = settings.build_password_reset_url(raw_token)
    try:
        email_service.send_password_reset_email(
            to_email=to_email,
            display_name=display_name,
            reset_url=reset_url,
            expires_minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES,
        )
    except EmailDeliveryError:
        logger.warning(
            "Password reset email delivery failed for user_id=%s.",
            user_id,
        )


def logout_current_session(
    db: Session,
    *,
    user_id: UUID,
    session_id: UUID,
    client_ip: str | None,
    user_agent: str | None,
) -> None:
    """Revoke the caller's current UserSession and its outstanding refresh tokens."""
    now = datetime.now(timezone.utc)
    session_record = db.scalar(
        select(UserSession)
        .where(
            UserSession.id == session_id,
            UserSession.user_id == user_id,
        )
        .with_for_update()
    )
    if session_record is None:
        return

    if session_record.revoked_at is None:
        session_record.revoked_at = now
        session_record.revoke_reason = "user_logout"

    _revoke_session_tokens(db, [session_record.id], now)

    _record_auth_audit(
        db,
        action="auth.logout",
        outcome=AuditOutcome.SUCCESS,
        resource_type="user_session",
        user_id=user_id,
        resource_id=session_record.id,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    db.commit()


def logout_all_sessions(
    db: Session,
    *,
    user_id: UUID,
    client_ip: str | None,
    user_agent: str | None,
) -> int:
    """Revoke all active sessions and outstanding refresh tokens belonging to user_id."""
    now = datetime.now(timezone.utc)
    revoked_ids = _revoke_all_user_sessions(
        db,
        user_id=user_id,
        now=now,
        reason="user_logout_all",
    )

    _record_auth_audit(
        db,
        action="auth.logout_all",
        outcome=AuditOutcome.SUCCESS,
        resource_type="user",
        user_id=user_id,
        resource_id=user_id,
        ip_address=client_ip,
        user_agent=user_agent,
        details={"revoked_session_count": len(revoked_ids)},
    )
    db.commit()
    return len(revoked_ids)


def list_active_sessions(db: Session, *, user_id: UUID) -> list[UserSession]:
    """Return all active, non-expired sessions owned by user_id."""
    now = datetime.now(timezone.utc)
    return list(
        db.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
            )
            .order_by(UserSession.last_used_at.desc(), UserSession.created_at.desc())
        ).all()
    )


def revoke_user_session(
    db: Session,
    *,
    user_id: UUID,
    target_session_id: UUID,
    client_ip: str | None,
    user_agent: str | None,
) -> None:
    """Revoke a specific session owned by user_id and its outstanding refresh tokens.

    Raises SessionNotFoundError if the session does not exist or belongs to another user,
    never disclosing cross-user session existence.
    """
    now = datetime.now(timezone.utc)
    target = db.scalar(
        select(UserSession)
        .where(
            UserSession.id == target_session_id,
            UserSession.user_id == user_id,
        )
        .with_for_update()
    )
    if target is None:
        raise SessionNotFoundError("Session not found.")

    if target.revoked_at is None:
        target.revoked_at = now
        target.revoke_reason = "user_session_revoked"

    _revoke_session_tokens(db, [target.id], now)

    _record_auth_audit(
        db,
        action="auth.session_revoked",
        outcome=AuditOutcome.SUCCESS,
        resource_type="user_session",
        user_id=user_id,
        resource_id=target.id,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    db.commit()


def request_password_reset(
    db: Session,
    *,
    email: str,
    email_service: EmailService,
    client_ip: str | None,
    user_agent: str | None,
) -> None:
    """Issue a 30-minute single-use PASSWORD_RESET token for eligible verified active accounts.

    Silently returns for unknown, unverified, inactive, or deleted emails without creating
    tokens, emails, or account-revealing audit records.
    """
    normalized_email = normalize_email(email)
    user = db.scalar(select(User).where(func.lower(User.email) == normalized_email))
    if (
        user is None
        or user.deleted_at is not None
        or user.email_verified_at is None
        or user.status != AccountStatus.ACTIVE
    ):
        return

    now = datetime.now(timezone.utc)
    raw_token = generate_opaque_token(32)
    token_digest = hash_token(raw_token)
    expires_at = now + timedelta(minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES)

    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == AuthTokenPurpose.PASSWORD_RESET,
            AuthToken.consumed_at.is_(None),
            AuthToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    reset_token = AuthToken(
        user_id=user.id,
        token_hash=token_digest,
        purpose=AuthTokenPurpose.PASSWORD_RESET,
        target_email=None,
        created_at=now,
        expires_at=expires_at,
    )
    db.add(reset_token)

    _record_auth_audit(
        db,
        action="auth.password_reset_requested",
        outcome=AuditOutcome.SUCCESS,
        resource_type="user",
        user_id=user.id,
        resource_id=user.id,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    db.commit()

    _deliver_password_reset_email_safely(
        email_service=email_service,
        to_email=normalized_email,
        display_name=user.display_name,
        raw_token=raw_token,
        user_id=user.id,
    )


def reset_password_with_token(
    db: Session,
    *,
    raw_token: str,
    new_password: str,
    client_ip: str | None,
    user_agent: str | None,
) -> None:
    """Validate and consume a PASSWORD_RESET token, update password, and revoke all sessions."""
    token_digest = hash_token(raw_token)
    now = datetime.now(timezone.utc)

    token_record = db.scalar(
        select(AuthToken)
        .where(AuthToken.token_hash == token_digest)
        .with_for_update()
    )
    if (
        token_record is None
        or token_record.purpose != AuthTokenPurpose.PASSWORD_RESET
        or token_record.consumed_at is not None
        or token_record.revoked_at is not None
        or token_record.expires_at <= now
    ):
        _record_auth_audit(
            db,
            action="auth.password_reset_failed",
            outcome=AuditOutcome.DENIED,
            resource_type="auth_token",
            user_id=token_record.user_id if token_record is not None else None,
            resource_id=token_record.id if token_record is not None else None,
            ip_address=client_ip,
            user_agent=user_agent,
            reason="invalid_or_expired_reset_token",
        )
        db.commit()
        raise InvalidPasswordResetTokenError("Invalid or expired password reset token.")

    user = db.scalar(
        select(User).where(User.id == token_record.user_id).with_for_update()
    )
    if (
        user is None
        or user.deleted_at is not None
        or user.email_verified_at is None
        or user.status != AccountStatus.ACTIVE
    ):
        _record_auth_audit(
            db,
            action="auth.password_reset_failed",
            outcome=AuditOutcome.DENIED,
            resource_type="user",
            user_id=token_record.user_id,
            resource_id=token_record.user_id,
            ip_address=client_ip,
            user_agent=user_agent,
            reason="account_ineligible_for_reset",
        )
        db.commit()
        raise InvalidPasswordResetTokenError("Invalid or expired password reset token.")

    user.hashed_password = hash_password(new_password)
    token_record.consumed_at = now

    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == AuthTokenPurpose.PASSWORD_RESET,
            AuthToken.id != token_record.id,
            AuthToken.consumed_at.is_(None),
            AuthToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    revoked_session_ids = _revoke_all_user_sessions(
        db,
        user_id=user.id,
        now=now,
        reason="password_reset",
    )

    _record_auth_audit(
        db,
        action="auth.password_reset_completed",
        outcome=AuditOutcome.SUCCESS,
        resource_type="user",
        user_id=user.id,
        resource_id=user.id,
        ip_address=client_ip,
        user_agent=user_agent,
        details={"revoked_session_count": len(revoked_session_ids)},
    )
    db.commit()


def change_user_password(
    db: Session,
    *,
    user_id: UUID,
    current_password: str,
    new_password: str,
    client_ip: str | None,
    user_agent: str | None,
) -> None:
    """Verify current password, update to a new Argon2id hash, and revoke all user sessions."""
    now = datetime.now(timezone.utc)
    user = db.scalar(select(User).where(User.id == user_id).with_for_update())
    if (
        user is None
        or user.deleted_at is not None
        or user.email_verified_at is None
        or user.status != AccountStatus.ACTIVE
    ):
        raise PasswordChangeError("Account is not eligible to change password.", status_code=403)

    if not verify_password(current_password, user.hashed_password):
        _record_auth_audit(
            db,
            action="auth.password_change_failed",
            outcome=AuditOutcome.FAILURE,
            resource_type="user",
            user_id=user.id,
            resource_id=user.id,
            ip_address=client_ip,
            user_agent=user_agent,
            reason="invalid_current_password",
        )
        db.commit()
        raise PasswordChangeError("Invalid authentication credentials.", status_code=401)

    if verify_password(new_password, user.hashed_password):
        raise PasswordChangeError(
            "New password must be different from your current password.",
            status_code=400,
        )

    user.hashed_password = hash_password(new_password)

    # Revoke any outstanding password reset tokens as a precaution
    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == AuthTokenPurpose.PASSWORD_RESET,
            AuthToken.consumed_at.is_(None),
            AuthToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    revoked_session_ids = _revoke_all_user_sessions(
        db,
        user_id=user.id,
        now=now,
        reason="password_changed",
    )

    _record_auth_audit(
        db,
        action="auth.password_changed",
        outcome=AuditOutcome.SUCCESS,
        resource_type="user",
        user_id=user.id,
        resource_id=user.id,
        ip_address=client_ip,
        user_agent=user_agent,
        details={"revoked_session_count": len(revoked_session_ids)},
    )
    db.commit()
