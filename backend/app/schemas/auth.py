"""Pydantic schemas for authentication Batches 2-5 endpoints."""
from datetime import datetime
from typing import List, Optional
from uuid import UUID
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.core.config import settings
from app.models.enums import AccountStatus


def _validate_password_policy(value: str) -> str:
    """Shared password policy validator (Batch 2 invariant: 12-128 chars, not whitespace-only)."""
    if not value or not value.strip():
        raise ValueError("Password must not be empty or whitespace-only.")
    if len(value) < settings.PASSWORD_MIN_LENGTH:
        raise ValueError(
            f"Password must be at least {settings.PASSWORD_MIN_LENGTH} characters long."
        )
    if len(value) > settings.PASSWORD_MAX_LENGTH:
        raise ValueError(
            f"Password must be at most {settings.PASSWORD_MAX_LENGTH} characters long."
        )
    return value


class RegisterRequest(BaseModel):
    display_name: str = Field(..., max_length=255)
    email: EmailStr
    password: str = Field(..., repr=False)

    @field_validator("display_name")
    @classmethod
    def validate_display_name(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Display name must not be empty.")
        if len(trimmed) > 100:
            raise ValueError("Display name must be at most 100 characters.")
        return trimmed

    @field_validator("email")
    @classmethod
    def normalize_email_field(cls, value: EmailStr) -> str:
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password_policy(value)


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=512, repr=False)

    @field_validator("token")
    @classmethod
    def validate_token(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Verification token must not be empty.")
        return trimmed


class ResendVerificationRequest(BaseModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email_field(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=settings.PASSWORD_MAX_LENGTH, repr=False)

    @field_validator("email")
    @classmethod
    def normalize_email_field(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class ForgotPasswordRequest(BaseModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email_field(cls, value: EmailStr) -> str:
        return str(value).strip().lower()


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=512, repr=False)
    new_password: str = Field(..., repr=False)

    @field_validator("token")
    @classmethod
    def validate_token(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("Password reset token must not be empty.")
        return trimmed

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return _validate_password_policy(value)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(
        ..., min_length=1, max_length=settings.PASSWORD_MAX_LENGTH, repr=False
    )
    new_password: str = Field(..., repr=False)

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, value: str) -> str:
        return _validate_password_policy(value)


class UserPublicResponse(BaseModel):
    """Safe user profile subset returned after authentication (never includes hashes/tokens)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: str
    display_name: str
    full_name: str
    status: AccountStatus
    email_verified_at: Optional[datetime] = None


class LoginResponse(BaseModel):
    message: str
    user: UserPublicResponse


class CsrfResponse(BaseModel):
    csrf_token: str


class SessionInfo(BaseModel):
    """Safe active session metadata returned by GET /api/v1/auth/sessions."""

    session_id: UUID
    created_at: datetime
    last_used_at: datetime
    expires_at: datetime
    is_current: bool
    user_agent: Optional[str] = None


class SessionListResponse(BaseModel):
    sessions: List[SessionInfo]


class MessageResponse(BaseModel):
    message: str
