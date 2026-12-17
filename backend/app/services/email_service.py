"""Email service abstraction with local development capture and production provider interface."""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from threading import Lock
from typing import List

from app.core.config import settings

logger = logging.getLogger(__name__)


class EmailDeliveryError(Exception):
    """Raised when an email backend fails to deliver a message."""


@dataclass(frozen=True)
class CapturedVerificationEmail:
    """Captured verification email metadata for local development and testing."""

    to_email: str
    display_name: str
    verification_url: str
    subject: str
    sent_at: datetime


@dataclass(frozen=True)
class CapturedPasswordResetEmail:
    """Captured password-reset email metadata for local development and testing."""

    to_email: str
    display_name: str
    reset_url: str
    expires_minutes: int
    subject: str
    body_text: str
    sent_at: datetime


class EmailService(ABC):
    """Abstract email delivery service."""

    @abstractmethod
    def send_verification_email(
        self,
        to_email: str,
        display_name: str,
        verification_url: str,
    ) -> None:
        """Deliver an email verification message containing the verification URL."""

    def send_password_reset_email(
        self,
        to_email: str,
        display_name: str,
        reset_url: str,
        expires_minutes: int,
    ) -> None:
        """Deliver a password-reset message containing the reset URL and expiry warning."""
        raise NotImplementedError("Subclasses must implement send_password_reset_email.")


class LocalDevelopmentEmailService(EmailService):
    """Development-only email service that captures messages locally in memory.

    Development-only visibility is strictly disabled when running under production settings.
    """

    def __init__(self) -> None:
        if settings.is_production:
            raise RuntimeError(
                "LocalDevelopmentEmailService cannot be initialized in production."
            )
        self._lock = Lock()
        self._outbox: List[CapturedVerificationEmail] = []
        self._reset_outbox: List[CapturedPasswordResetEmail] = []

    def send_verification_email(
        self,
        to_email: str,
        display_name: str,
        verification_url: str,
    ) -> None:
        if settings.is_production or not settings.EMAIL_DEV_CAPTURE_ENABLED:
            raise RuntimeError(
                "Development email capture is disabled in the current configuration."
            )

        message = CapturedVerificationEmail(
            to_email=to_email,
            display_name=display_name,
            verification_url=verification_url,
            subject="Verify your MediVault email address",
            sent_at=datetime.now(timezone.utc),
        )
        with self._lock:
            self._outbox.append(message)

        # Never log verification tokens or URLs containing tokens.
        logger.info("Verification email captured in local development outbox.")

    def send_password_reset_email(
        self,
        to_email: str,
        display_name: str,
        reset_url: str,
        expires_minutes: int,
    ) -> None:
        if settings.is_production or not settings.EMAIL_DEV_CAPTURE_ENABLED:
            raise RuntimeError(
                "Development email capture is disabled in the current configuration."
            )

        body_text = (
            f"Hello {display_name},\n\n"
            "We received a request to reset your MediVault account password. "
            "Use the link below to set a new password:\n"
            f"{reset_url}\n\n"
            f"This link expires in {expires_minutes} minutes and can only be used once.\n\n"
            "If you did not request a password reset, please ignore this email; "
            "your password will remain unchanged."
        )
        message = CapturedPasswordResetEmail(
            to_email=to_email,
            display_name=display_name,
            reset_url=reset_url,
            expires_minutes=expires_minutes,
            subject="Reset your MediVault password",
            body_text=body_text,
            sent_at=datetime.now(timezone.utc),
        )
        with self._lock:
            self._reset_outbox.append(message)

        # Never log reset tokens or URLs containing tokens.
        logger.info("Password reset email captured in local development outbox.")

    def get_outbox(self) -> List[CapturedVerificationEmail]:
        """Return captured verification emails in development/test environments only."""
        if settings.is_production or not settings.EMAIL_DEV_CAPTURE_ENABLED:
            raise RuntimeError(
                "Outbox inspection is forbidden when dev capture is disabled or in production."
            )
        with self._lock:
            return list(self._outbox)

    def get_password_reset_outbox(self) -> List[CapturedPasswordResetEmail]:
        """Return captured password-reset emails in development/test environments only."""
        if settings.is_production or not settings.EMAIL_DEV_CAPTURE_ENABLED:
            raise RuntimeError(
                "Outbox inspection is forbidden when dev capture is disabled or in production."
            )
        with self._lock:
            return list(self._reset_outbox)

    def clear_outbox(self) -> None:
        """Clear captured emails (primarily for test isolation)."""
        if settings.is_production:
            raise RuntimeError("Forbidden in production.")
        with self._lock:
            self._outbox.clear()
            self._reset_outbox.clear()


class ProviderEmailService(EmailService):
    """Transactional email provider adapter for staging/production environments.

    Ready for integration with SMTP, Amazon SES, Postmark, or Resend without
    requiring provider credentials during early development.
    """

    def send_verification_email(
        self,
        to_email: str,
        display_name: str,
        verification_url: str,
    ) -> None:
        raise EmailDeliveryError(
            "Transactional email provider is not configured for this environment."
        )

    def send_password_reset_email(
        self,
        to_email: str,
        display_name: str,
        reset_url: str,
        expires_minutes: int,
    ) -> None:
        raise EmailDeliveryError(
            "Transactional email provider is not configured for this environment."
        )


_local_dev_email_service: LocalDevelopmentEmailService | None = None
_provider_email_service: ProviderEmailService | None = None


def get_email_service() -> EmailService:
    """FastAPI dependency returning the configured EmailService implementation."""
    global _local_dev_email_service, _provider_email_service

    if settings.is_production or settings.EMAIL_BACKEND == "provider":
        if _provider_email_service is None:
            _provider_email_service = ProviderEmailService()
        return _provider_email_service

    if _local_dev_email_service is None:
        _local_dev_email_service = LocalDevelopmentEmailService()
    return _local_dev_email_service
