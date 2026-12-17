"""Cryptographic security utilities for password hashing and token handling."""
import hashlib
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError, VerificationError
from argon2.low_level import Type

from app.core.config import settings


def _build_password_hasher() -> PasswordHasher:
    return PasswordHasher(
        time_cost=settings.ARGON2_TIME_COST,
        memory_cost=settings.ARGON2_MEMORY_COST,
        parallelism=settings.ARGON2_PARALLELISM,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


_password_hasher = _build_password_hasher()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not plain_password:
        raise ValueError("Password must not be empty.")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    if not plain_password or not hashed_password:
        return False
    try:
        return _password_hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def generate_opaque_token(num_bytes: int = 32) -> str:
    """Generate a URL-safe cryptographically secure opaque random token."""
    return secrets.token_urlsafe(num_bytes)


def hash_token(raw_token: str) -> bytes:
    """Compute the raw 32-byte SHA-256 digest of a token for database storage/lookup."""
    return hashlib.sha256(raw_token.encode("utf-8")).digest()


def normalize_email(email: str) -> str:
    """Normalize an email address consistently for storage and case-insensitive lookup."""
    return email.strip().lower()

