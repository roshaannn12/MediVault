"""Extensible rate-limiting abstraction for authentication endpoints."""
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass
from threading import Lock
import time
from typing import Deque, Dict


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a rate-limit check."""

    allowed: bool
    remaining: int
    retry_after_seconds: int


class RateLimiter(ABC):
    """Abstract rate limiter interface suitable for swapping in Redis/distributed stores."""

    @abstractmethod
    def check_and_consume(
        self,
        key: str,
        max_requests: int,
        window_seconds: int,
    ) -> RateLimitResult:
        """Consume one request token for `key` if within the allowed quota."""

    @abstractmethod
    def reset(self) -> None:
        """Reset stored counters (primarily for test isolation)."""


class InMemoryRateLimiter(RateLimiter):
    """Thread-safe sliding-window in-memory rate limiter for local development and tests.

    NOTE: This in-memory implementation is single-process only and is NOT suitable
    as distributed rate-limiting protection across multiple production workers/instances.
    Production deployments should bind a Redis/Valkey-backed `RateLimiter` implementation.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._buckets: Dict[str, Deque[float]] = {}

    def check_and_consume(
        self,
        key: str,
        max_requests: int,
        window_seconds: int,
    ) -> RateLimitResult:
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            timestamps = self._buckets.setdefault(key, deque())
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()

            if len(timestamps) >= max_requests:
                oldest = timestamps[0]
                retry_after = max(1, int(window_seconds - (now - oldest)) + 1)
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    retry_after_seconds=retry_after,
                )

            timestamps.append(now)
            remaining = max(0, max_requests - len(timestamps))
            return RateLimitResult(
                allowed=True,
                remaining=remaining,
                retry_after_seconds=0,
            )

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


_resend_rate_limiter = InMemoryRateLimiter()
_login_rate_limiter = InMemoryRateLimiter()
_forgot_password_rate_limiter = InMemoryRateLimiter()
_reset_password_rate_limiter = InMemoryRateLimiter()
_change_password_rate_limiter = InMemoryRateLimiter()


def get_resend_rate_limiter() -> RateLimiter:
    """FastAPI dependency providing the resend-verification rate limiter."""
    return _resend_rate_limiter


def get_login_rate_limiter() -> RateLimiter:
    """FastAPI dependency providing the login rate limiter."""
    return _login_rate_limiter


def get_forgot_password_rate_limiter() -> RateLimiter:
    """FastAPI dependency providing the forgot-password rate limiter."""
    return _forgot_password_rate_limiter


def get_reset_password_rate_limiter() -> RateLimiter:
    """FastAPI dependency providing the reset-password rate limiter."""
    return _reset_password_rate_limiter


def get_change_password_rate_limiter() -> RateLimiter:
    """FastAPI dependency providing the change-password rate limiter."""
    return _change_password_rate_limiter

