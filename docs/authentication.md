# MediVault Authentication Architecture

This document describes MediVault's implemented authentication architecture (Batches 1–5).

## Overview

- **Password hashing**: Argon2id (`argon2-cffi`, minimum length 12, maximum length 128).
- **Access tokens**: Short-lived signed JWTs (15 minutes, pinned `HS256` algorithm) stored exclusively in an `HttpOnly` cookie (`mv_access_token`, path `/api/v1`). Claims are restricted to `sub`, `sid`, `type`, `iat`, `exp`, `jti`, `iss`, and `aud`.
- **Refresh tokens**: Opaque 256-bit random tokens (`secrets.token_urlsafe(32)`) stored exclusively in PostgreSQL as raw 32-byte SHA-256 digests (`refresh_tokens.token_hash`), delivered in an `HttpOnly` cookie (`mv_refresh_token`, path `/api/v1/auth`).
- **Sessions**: Tracked in `user_sessions` with an absolute 30-day lifetime from creation. Refresh rotation never extends `user_sessions.expires_at`.
- **CSRF protection**: Origin/Referer validation plus HMAC-SHA256 signed double-submit CSRF tokens (`GET /api/v1/auth/csrf` sets `mv_csrf_token` cookie and returns `csrf_token` for the `X-CSRF-Token` request header).
- **Clinical isolation**: Authentication alone never grants access to patient records. Protected clinical endpoints still require verified `ACTIVE` user status, `FamilyMember` membership, and explicit `PatientProfileAccess` ACL grants (`linked_user_id` never bypasses ACLs).

---

## Session Management & Logout Behavior (Batch 4)

### 1. Immediate Access-Token Invalidation on Revocation

Although access JWTs carry a 15-minute `exp` claim, protected endpoints validate requests through `get_current_auth_context` ([dependencies.py](file:///c:/Users/Roshan/MediVault/backend/app/core/dependencies.py)):

1. Decodes and verifies the JWT signature, pinned algorithm, issuer, audience, expiry, and `type == "access"`.
2. Queries `user_sessions` for `(id = sid, user_id = sub)` and requires `revoked_at IS NULL` and `expires_at > now()`.
3. Verifies the user account remains verified, active, and non-deleted.

Because every authenticated request checks the backing `UserSession` row, revoking a session via logout, logout-all, individual revocation, or refresh-token reuse detection invalidates all already-issued access JWTs for that session **immediately**, without waiting up to 15 minutes for JWT expiration.

### 2. Logout Current Device (`POST /api/v1/auth/logout`)

- Requires an active authenticated session (`get_current_auth_context`) and valid CSRF + Origin (`require_csrf_protection`).
- Locks the current `UserSession` row (`FOR UPDATE`), sets `revoked_at` and `revoke_reason = "user_logout"` (without overwriting if already revoked), and revokes all unconsumed/unrevoked `RefreshToken` rows for that session.
- Records an `auth.logout` audit event in `audit_logs`.
- Clears `mv_access_token`, `mv_refresh_token`, and `mv_csrf_token` cookies using matching paths and security flags.
- Repeated requests with stale/revoked session cookies are rejected (`401`) and never reactivate the session or alter any other device session. Concurrent calls at the service layer are idempotent.

### 3. Logout All Devices (`POST /api/v1/auth/logout-all`)

- Requires an active authenticated session and valid CSRF + Origin.
- Locks all active (`revoked_at IS NULL`) `UserSession` rows belonging **only** to `auth.user.id` (`ORDER BY id FOR UPDATE` to avoid deadlocks).
- Sets `revoked_at` and `revoke_reason = "user_logout_all"` on those sessions and revokes all outstanding `RefreshToken` rows across them.
- Never modifies sessions belonging to other users or previously revoked sessions.
- Records an `auth.logout_all` audit event including `revoked_session_count`.
- Clears the current browser's `mv_access_token`, `mv_refresh_token`, and `mv_csrf_token` cookies.

### 4. List Active Sessions (`GET /api/v1/auth/sessions`)

- Read-only endpoint requiring authentication (`get_current_auth_context`).
- Returns only active, non-expired (`revoked_at IS NULL AND expires_at > now()`) sessions owned by the authenticated user, ordered by `last_used_at DESC, created_at DESC`.
- Exposes only safe session metadata:
  - `session_id`
  - `created_at`
  - `last_used_at`
  - `expires_at`
  - `is_current` (`true` for the session making the request)
  - `user_agent`
- Never exposes IP addresses, refresh tokens, token hashes, JWTs, or user secrets.

### 5. Revoke Specific Session (`DELETE /api/v1/auth/sessions/{session_id}`)

- Requires authentication and valid CSRF + Origin.
- Enforces **strict session ownership**: queries and locks `UserSession` filtering by both `id == session_id` AND `user_id == auth.user.id`.
- If no matching owned session exists (including when `session_id` belongs to a different user), returns `404 Not Found` without disclosing whether the session ID exists for another user.
- Sets `revoked_at` and `revoke_reason = "user_session_revoked"` (idempotent on repeated revocation of an already-revoked non-current session), revokes all outstanding refresh tokens for that session, and records an `auth.session_revoked` audit event.
- If the user revokes their **current** session (`session_id == auth.session.id`), clears the current browser's `mv_access_token`, `mv_refresh_token`, and `mv_csrf_token` cookies; revoking another device's session keeps the current browser's session cookies intact.

---

## Password Reset & Password Change (Batch 5)

### 1. Forgot-Password Workflow (`POST /api/v1/auth/forgot-password`)

- Accepts `{ "email": "..." }`, normalizes the email (`strip().lower()`), and enforces rate limits by both normalized email (`3` requests / `900s`) and client IP (`15` requests / `900s`) prior to database lookup.
- Always returns `202 Accepted` with the generic message `"If an account exists for this email, password reset instructions will be sent."` regardless of account existence, verification status, deactivation, deletion, or email delivery outcome.
- Only eligible accounts (`deleted_at IS NULL`, `email_verified_at IS NOT NULL`, `status == ACTIVE`) receive a reset token and email.
- Revokes older outstanding `PASSWORD_RESET` tokens for that user, generates a 256-bit opaque token (`secrets.token_urlsafe(32)`), stores only its 32-byte SHA-256 hash (`AuthToken.token_hash`) with `purpose = PASSWORD_RESET`, `target_email = NULL`, and a **30-minute** expiry, and logs `auth.password_reset_requested` without creating account-leaking audit entries for unknown emails.

### 2. Password-Reset Workflow (`POST /api/v1/auth/reset-password`)

- Accepts `{ "token": "...", "new_password": "..." }`, enforces IP rate limiting (`10` attempts / `900s`), and validates `new_password` against the shared Batch 2 password policy (`12`–`128` characters, not whitespace-only).
- Hashes the submitted token with SHA-256 and locks the `AuthToken` row (`FOR UPDATE`) inside a single transaction.
- Verifies `purpose == PASSWORD_RESET`, `consumed_at IS NULL`, `revoked_at IS NULL`, `expires_at > now()`, and active verified user eligibility. Concurrent requests submitting the same token are serialized by the row lock so only the first request can succeed.
- Updates `users.hashed_password` using Argon2id, sets `consumed_at = now()`, revokes any other outstanding `PASSWORD_RESET` tokens for that user, revokes **all** active `UserSession`s (`revoke_reason = "password_reset"`) and all outstanding `RefreshToken`s across those sessions, records `auth.password_reset_completed`, and clears any auth/CSRF cookies on the response.
- Every previously issued access JWT and refresh token is immediately invalidated; the user must sign in again with the new password.

### 3. Password-Change Workflow (`POST /api/v1/auth/change-password`)

- Requires an active authenticated session (`get_current_auth_context`) and CSRF + Origin validation (`require_csrf_protection`).
- Rate-limited per authenticated user (`5` attempts / `900s`).
- Verifies `current_password` via Argon2id against `users.hashed_password` (returning `401` on mismatch), validates `new_password` against the `12`–`128` character policy, and rejects a `new_password` identical to the current password (`400`).
- Atomically updates `users.hashed_password` with Argon2id, revokes any outstanding `PASSWORD_RESET` tokens, revokes **all** active `UserSession`s (`revoke_reason = "password_changed"`) and all outstanding `RefreshToken`s, logs `auth.password_changed`, and clears `mv_access_token`, `mv_refresh_token`, and `mv_csrf_token` cookies.

### 4. Email Delivery & Rate-Limiting Limitations

- **Email delivery**: Local development uses `LocalDevelopmentEmailService` (in-memory outbox capture; forbidden when `ENVIRONMENT=production`). Production environments use `ProviderEmailService`, which is an unconfigured transactional provider interface stub until SMTP/SES/Postmark/Resend credentials and transport integration are wired.
- **Rate limiting**: `InMemoryRateLimiter` is process-local sliding-window storage intended for local development and automated tests only. Multi-worker production deployments must bind a distributed Redis/Valkey `RateLimiter` implementation.

