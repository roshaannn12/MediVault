"""Comprehensive tests for MediVault Authentication Batch 5:
Forgot Password, Reset Password, and Change Password.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.security import (
    generate_opaque_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.main import app as fastapi_app
from app.models import (
    AccountStatus,
    AuditLog,
    AuditOutcome,
    AuthToken,
    AuthTokenPurpose,
    RefreshToken,
    User,
    UserSession,
)
from app.services.auth_service import InvalidPasswordResetTokenError, reset_password_with_token
from app.services.email_service import (
    EmailDeliveryError,
    EmailService,
    LocalDevelopmentEmailService,
    ProviderEmailService,
    get_email_service,
)


def _extract_token(url: str) -> str:
    return parse_qs(urlparse(url).query)["token"][0]


def _create_user(
    db: Session,
    email: str = "user@example.com",
    password: str = "InitialPassw0rd!2026",
    display_name: str = "Batch5 User",
    status: AccountStatus = AccountStatus.ACTIVE,
    verified_at: datetime | None = None,
    deleted_at: datetime | None = None,
) -> User:
    if status == AccountStatus.ACTIVE and verified_at is None and deleted_at is None:
        verified_at = datetime.now(timezone.utc)
    user = User(
        email=email.strip().lower(),
        hashed_password=hash_password(password),
        full_name=display_name,
        display_name=display_name,
        status=status,
        email_verified_at=verified_at,
        deleted_at=deleted_at,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _login_device(
    client: TestClient,
    email: str,
    password: str = "InitialPassw0rd!2026",
) -> str:
    csrf = client.get("/api/v1/auth/csrf").json()["csrf_token"]
    r = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
    )
    assert r.status_code == 200
    return csrf


def _csrf_headers(csrf: str) -> dict[str, str]:
    return {settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"}


# ===========================================================================
# FORGOT PASSWORD TESTS
# ===========================================================================

class TestForgotPassword:
    """Tests for POST /api/v1/auth/forgot-password."""

    def test_forgot_password_for_eligible_user_creates_hashed_30m_token_and_email(
        self,
        auth_client: TestClient,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        user = _create_user(db_session, email="forgot@example.com", display_name="Alice")

        resp = auth_client.post(
            "/api/v1/auth/forgot-password",
            json={"email": "  FORGOT@Example.COM "},
        )
        assert resp.status_code == 202
        assert "token" not in resp.json()

        tokens = db_session.scalars(
            select(AuthToken).where(
                AuthToken.user_id == user.id,
                AuthToken.purpose == AuthTokenPurpose.PASSWORD_RESET,
            )
        ).all()
        assert len(tokens) == 1
        tok = tokens[0]
        assert tok.target_email is None
        assert len(tok.token_hash) == 32
        delta = tok.expires_at - tok.created_at
        assert timedelta(minutes=29, seconds=50) <= delta <= timedelta(minutes=30, seconds=10)

        outbox = dev_email_service.get_password_reset_outbox()
        assert len(outbox) == 1
        mail = outbox[0]
        assert mail.to_email == "forgot@example.com"
        assert mail.expires_minutes == 30
        assert "30 minutes" in mail.body_text
        assert "ignore this email" in mail.body_text.lower()
        assert settings.PASSWORD_RESET_PATH in mail.reset_url
        raw_token = _extract_token(mail.reset_url)
        assert raw_token not in resp.text
        assert hash_token(raw_token) == tok.token_hash

        audit = db_session.scalar(
            select(AuditLog).where(
                AuditLog.user_id == user.id,
                AuditLog.action == "auth.password_reset_requested",
            )
        )
        assert audit is not None
        assert audit.outcome == AuditOutcome.SUCCESS

    def test_unknown_unverified_inactive_deleted_emails_return_identical_response_and_no_audit(
        self,
        auth_client: TestClient,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        _create_user(
            db_session,
            email="unverified@example.com",
            status=AccountStatus.PENDING_VERIFICATION,
            verified_at=None,
        )
        _create_user(
            db_session,
            email="deactivated@example.com",
            status=AccountStatus.DEACTIVATED,
            verified_at=datetime.now(timezone.utc),
        )
        _create_user(
            db_session,
            email="deleted@example.com",
            status=AccountStatus.ACTIVE,
            verified_at=datetime.now(timezone.utc),
            deleted_at=datetime.now(timezone.utc),
        )

        responses = [
            auth_client.post("/api/v1/auth/forgot-password", json={"email": email})
            for email in (
                "unknown@example.com",
                "unverified@example.com",
                "deactivated@example.com",
                "deleted@example.com",
            )
        ]

        assert all(r.status_code == 202 for r in responses)
        assert len({r.text for r in responses}) == 1
        assert len(dev_email_service.get_password_reset_outbox()) == 0
        assert db_session.scalar(select(func.count()).select_from(AuthToken)) == 0
        assert db_session.scalar(select(func.count()).select_from(AuditLog)) == 0

    def test_forgot_password_revokes_previous_outstanding_reset_tokens(
        self,
        auth_client: TestClient,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        user = _create_user(db_session, email="revoke_old_reset@example.com")

        auth_client.post("/api/v1/auth/forgot-password", json={"email": user.email})
        auth_client.post("/api/v1/auth/forgot-password", json={"email": user.email})

        tokens = db_session.scalars(
            select(AuthToken)
            .where(AuthToken.user_id == user.id)
            .order_by(AuthToken.created_at.asc())
        ).all()
        assert len(tokens) == 2
        assert tokens[0].revoked_at is not None
        assert tokens[1].revoked_at is None

        outbox = dev_email_service.get_password_reset_outbox()
        assert len(outbox) == 2
        old_raw = _extract_token(outbox[0].reset_url)
        new_raw = _extract_token(outbox[1].reset_url)
        assert old_raw != new_raw

    def test_forgot_password_survives_email_delivery_failure(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="maildown@example.com")

        class FailingEmail(EmailService):
            def send_verification_email(self, to_email: str, display_name: str, verification_url: str) -> None:
                raise EmailDeliveryError("down")

            def send_password_reset_email(self, to_email: str, display_name: str, reset_url: str, expires_minutes: int) -> None:
                raise EmailDeliveryError("down")

        fastapi_app.dependency_overrides[get_email_service] = lambda: FailingEmail()
        resp = auth_client.post("/api/v1/auth/forgot-password", json={"email": user.email})
        assert resp.status_code == 202
        assert db_session.scalar(select(func.count()).select_from(AuthToken)) == 1

    def test_forgot_password_rate_limiting_by_email_and_ip(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_user(db_session, email="rl_forgot@example.com")
        max_req = settings.FORGOT_PASSWORD_RATE_LIMIT_MAX_REQUESTS

        for _ in range(max_req):
            r = auth_client.post("/api/v1/auth/forgot-password", json={"email": "rl_forgot@example.com"})
            assert r.status_code == 202

        blocked_email = auth_client.post("/api/v1/auth/forgot-password", json={"email": "rl_forgot@example.com"})
        assert blocked_email.status_code == 429
        assert "Retry-After" in blocked_email.headers

        # IP limit triggers across distinct emails after max_req * 5 total requests
        for idx in range(max_req * 5 - max_req):
            r = auth_client.post("/api/v1/auth/forgot-password", json={"email": f"other{idx}@example.com"})
            assert r.status_code == 202
        blocked_ip = auth_client.post("/api/v1/auth/forgot-password", json={"email": "final_ip@example.com"})
        assert blocked_ip.status_code == 429
        assert "Retry-After" in blocked_ip.headers


# ===========================================================================
# RESET PASSWORD TESTS
# ===========================================================================

class TestResetPassword:
    """Tests for POST /api/v1/auth/reset-password."""

    def test_valid_reset_updates_password_consumes_token_and_revokes_all_sessions(
        self,
        auth_client: TestClient,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        alice = _create_user(db_session, email="alice_reset@example.com", password="OldPassword!2026")
        bob = _create_user(db_session, email="bob_reset@example.com", password="BobPassword!2026")

        csrf_a1 = _login_device(auth_client, alice.email, "OldPassword!2026")
        with TestClient(fastapi_app) as alice_dev2, TestClient(fastapi_app) as bob_dev:
            csrf_a2 = _login_device(alice_dev2, alice.email, "OldPassword!2026")
            _login_device(bob_dev, bob.email, "BobPassword!2026")

            assert auth_client.post("/api/v1/auth/forgot-password", json={"email": alice.email}).status_code == 202
            raw_token = _extract_token(dev_email_service.get_password_reset_outbox()[0].reset_url)

            r_reset = auth_client.post(
                "/api/v1/auth/reset-password",
                json={"token": raw_token, "new_password": "NewStrongPassword!2026"},
            )
            assert r_reset.status_code == 200
            assert "NewStrongPassword!2026" not in r_reset.text

            db_session.expire_all()
            reloaded_alice = db_session.scalar(select(User).where(User.id == alice.id))
            assert reloaded_alice.hashed_password.startswith("$argon2id$")
            assert verify_password("NewStrongPassword!2026", reloaded_alice.hashed_password) is True
            assert verify_password("OldPassword!2026", reloaded_alice.hashed_password) is False

            # Token consumed and cannot be reused
            tok_rec = db_session.scalar(select(AuthToken).where(AuthToken.token_hash == hash_token(raw_token)))
            assert tok_rec.consumed_at is not None

            reuse_resp = auth_client.post(
                "/api/v1/auth/reset-password",
                json={"token": raw_token, "new_password": "AnotherPassword!2026"},
            )
            assert reuse_resp.status_code == 400

            # All of Alice's sessions & refresh tokens revoked; existing JWTs unusable immediately
            alice_sessions = db_session.scalars(select(UserSession).where(UserSession.user_id == alice.id)).all()
            assert len(alice_sessions) == 2
            assert all(s.revoked_at is not None and s.revoke_reason == "password_reset" for s in alice_sessions)
            alice_rts = db_session.scalars(
                select(RefreshToken).where(RefreshToken.session_id.in_([s.id for s in alice_sessions]))
            ).all()
            assert all(rt.revoked_at is not None for rt in alice_rts)
            assert alice_dev2.get("/api/v1/auth/sessions").status_code == 401
            assert alice_dev2.post("/api/v1/auth/refresh", headers=_csrf_headers(csrf_a2)).status_code == 401

            # Bob's session remains completely unaffected
            assert bob_dev.get("/api/v1/auth/sessions").status_code == 200

            # Alice cannot log in with old password, MUST succeed with new password
            csrf_login = auth_client.get("/api/v1/auth/csrf").json()["csrf_token"]
            assert auth_client.post(
                "/api/v1/auth/login",
                json={"email": alice.email, "password": "OldPassword!2026"},
                headers=_csrf_headers(csrf_login),
            ).status_code == 401
            assert auth_client.post(
                "/api/v1/auth/login",
                json={"email": alice.email, "password": "NewStrongPassword!2026"},
                headers=_csrf_headers(csrf_login),
            ).status_code == 200

            audit = db_session.scalar(
                select(AuditLog).where(
                    AuditLog.user_id == alice.id,
                    AuditLog.action == "auth.password_reset_completed",
                )
            )
            assert audit is not None
            assert audit.details["revoked_session_count"] == 2

    def test_expired_revoked_wrong_purpose_unknown_and_weak_password_rejected(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="bad_reset@example.com")
        now = datetime.now(timezone.utc)

        raw_expired = generate_opaque_token()
        raw_revoked = generate_opaque_token()
        raw_verify_purpose = generate_opaque_token()
        raw_valid = generate_opaque_token()

        db_session.add_all([
            AuthToken(
                user_id=user.id,
                token_hash=hash_token(raw_expired),
                purpose=AuthTokenPurpose.PASSWORD_RESET,
                target_email=None,
                created_at=now - timedelta(minutes=35),
                expires_at=now - timedelta(minutes=5),
            ),
            AuthToken(
                user_id=user.id,
                token_hash=hash_token(raw_revoked),
                purpose=AuthTokenPurpose.PASSWORD_RESET,
                target_email=None,
                created_at=now,
                expires_at=now + timedelta(minutes=30),
                revoked_at=now,
            ),
            AuthToken(
                user_id=user.id,
                token_hash=hash_token(raw_verify_purpose),
                purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
                target_email=user.email,
                created_at=now,
                expires_at=now + timedelta(hours=24),
            ),
            AuthToken(
                user_id=user.id,
                token_hash=hash_token(raw_valid),
                purpose=AuthTokenPurpose.PASSWORD_RESET,
                target_email=None,
                created_at=now,
                expires_at=now + timedelta(minutes=30),
            ),
        ])
        db_session.commit()

        for bad_tok in (raw_expired, raw_revoked, raw_verify_purpose, "unknown-token-value"):
            r = auth_client.post(
                "/api/v1/auth/reset-password",
                json={"token": bad_tok, "new_password": "ValidNewPassword!2026"},
            )
            assert r.status_code == 400

        # Weak password rejected with 422 and never echoed
        weak_pw = "short1"
        r_weak = auth_client.post(
            "/api/v1/auth/reset-password",
            json={"token": raw_valid, "new_password": weak_pw},
        )
        assert r_weak.status_code == 422
        assert weak_pw not in r_weak.text
        assert raw_valid not in r_weak.text

    def test_concurrent_reset_requests_only_one_consumes_token(
        self, auth_client: TestClient, db_session: Session, test_engine
    ):
        user = _create_user(db_session, email="conc_reset@example.com")
        now = datetime.now(timezone.utc)
        raw_tok = generate_opaque_token()
        db_session.add(
            AuthToken(
                user_id=user.id,
                token_hash=hash_token(raw_tok),
                purpose=AuthTokenPurpose.PASSWORD_RESET,
                target_email=None,
                created_at=now,
                expires_at=now + timedelta(minutes=30),
            )
        )
        db_session.commit()

        ThreadSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
        barrier = Barrier(2)

        def _worker(new_pw: str) -> int:
            s = ThreadSession()
            try:
                barrier.wait(timeout=5)
                try:
                    reset_password_with_token(
                        s,
                        raw_token=raw_tok,
                        new_password=new_pw,
                        client_ip="127.0.0.1",
                        user_agent="concurrent-reset",
                    )
                    return 200
                except InvalidPasswordResetTokenError:
                    return 400
            finally:
                s.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_worker, "ConcurrentPassOne!2026")
            f2 = pool.submit(_worker, "ConcurrentPassTwo!2026")
            statuses = sorted([f1.result(), f2.result()])

        assert statuses == [200, 400]


# ===========================================================================
# CHANGE PASSWORD TESTS
# ===========================================================================

class TestChangePassword:
    """Tests for POST /api/v1/auth/change-password."""

    def test_change_password_revokes_all_sessions_clears_cookies_and_updates_password(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="change@example.com", password="OldPassword!2026")
        csrf1 = _login_device(auth_client, user.email, "OldPassword!2026")

        with TestClient(fastapi_app) as dev2:
            _login_device(dev2, user.email, "OldPassword!2026")

            resp = auth_client.post(
                "/api/v1/auth/change-password",
                json={
                    "current_password": "OldPassword!2026",
                    "new_password": "BrandNewPassword!2026",
                },
                headers=_csrf_headers(csrf1),
            )
            assert resp.status_code == 200
            assert "OldPassword!2026" not in resp.text
            assert "BrandNewPassword!2026" not in resp.text

            # Cookies cleared
            set_cookies = resp.headers.get_list("set-cookie")
            cleared_names = {h.split("=", 1)[0] for h in set_cookies if "Max-Age=0" in h or '=""' in h}
            assert settings.ACCESS_COOKIE_NAME in cleared_names
            assert settings.REFRESH_COOKIE_NAME in cleared_names
            assert settings.CSRF_COOKIE_NAME in cleared_names

            # All sessions revoked immediately (current + dev2)
            db_session.expire_all()
            sessions = db_session.scalars(select(UserSession).where(UserSession.user_id == user.id)).all()
            assert len(sessions) == 2
            assert all(s.revoked_at is not None and s.revoke_reason == "password_changed" for s in sessions)
            rts = db_session.scalars(
                select(RefreshToken).where(RefreshToken.session_id.in_([s.id for s in sessions]))
            ).all()
            assert all(rt.revoked_at is not None for rt in rts)
            assert dev2.get("/api/v1/auth/sessions").status_code == 401

            # New password works, old password fails
            reloaded = db_session.scalar(select(User).where(User.id == user.id))
            assert verify_password("BrandNewPassword!2026", reloaded.hashed_password) is True
            assert verify_password("OldPassword!2026", reloaded.hashed_password) is False

            audit = db_session.scalar(
                select(AuditLog).where(
                    AuditLog.user_id == user.id,
                    AuditLog.action == "auth.password_changed",
                )
            )
            assert audit is not None
            assert audit.details["revoked_session_count"] == 2

    def test_change_password_validation_auth_csrf_and_rate_limiting(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="change_guard@example.com", password="OldPassword!2026")
        unauth_csrf = auth_client.get("/api/v1/auth/csrf").json()["csrf_token"]

        # Unauthenticated rejected
        assert auth_client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "OldPassword!2026", "new_password": "NewPassword!2026"},
            headers=_csrf_headers(unauth_csrf),
        ).status_code == 401

        csrf = _login_device(auth_client, user.email, "OldPassword!2026")

        # Missing CSRF rejected
        assert auth_client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "OldPassword!2026", "new_password": "NewPassword!2026"},
        ).status_code == 403

        # Weak new password rejected without leaking password
        r_weak = auth_client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "OldPassword!2026", "new_password": "weak"},
            headers=_csrf_headers(csrf),
        )
        assert r_weak.status_code == 422
        assert "weak" not in r_weak.text

        # Identical new password rejected
        r_same = auth_client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "OldPassword!2026", "new_password": "OldPassword!2026"},
            headers=_csrf_headers(csrf),
        )
        assert r_same.status_code == 400

        # Incorrect current password rejected, then hits rate limit after max attempts
        # Note: r_same already consumed 1 attempt, r_weak failed Pydantic before endpoint handler.
        remaining_allowed = settings.CHANGE_PASSWORD_RATE_LIMIT_MAX_ATTEMPTS - 1
        for _ in range(remaining_allowed):
            r_wrong = auth_client.post(
                "/api/v1/auth/change-password",
                json={"current_password": "WrongPassword!2026", "new_password": "ValidNewPassword!2026"},
                headers=_csrf_headers(csrf),
            )
            assert r_wrong.status_code == 401

        r_limited = auth_client.post(
            "/api/v1/auth/change-password",
            json={"current_password": "OldPassword!2026", "new_password": "ValidNewPassword!2026"},
            headers=_csrf_headers(csrf),
        )
        assert r_limited.status_code == 429
        assert "Retry-After" in r_limited.headers

    def test_provider_email_service_password_reset_stub_raises(self):
        provider = ProviderEmailService()
        with pytest.raises(EmailDeliveryError):
            provider.send_password_reset_email("a@b.com", "Alice", "http://localhost:5173/reset-password?token=x", 30)
