"""Comprehensive tests for MediVault Authentication Batch 2 and Batch 1 DB constraints."""
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse
import uuid

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, settings
from app.core.security import (
    generate_opaque_token,
    hash_password,
    hash_token,
    normalize_email,
    verify_password,
)
from app.models import (
    AccountStatus,
    AuthToken,
    AuthTokenPurpose,
    Family,
    FamilyMember,
    FamilyRole,
    PatientProfile,
    PatientProfileAccess,
    ProfileAccessLevel,
    RefreshToken,
    User,
    UserSession,
)
from app.services.auth_guards import (
    AccountAccessError,
    ClinicalAuthorizationError,
    ensure_user_can_access_clinical_resources,
    ensure_user_can_authenticate,
    require_patient_profile_access,
)
from app.services.email_service import (
    EmailDeliveryError,
    EmailService,
    LocalDevelopmentEmailService,
    ProviderEmailService,
)


def _extract_token_from_url(verification_url: str) -> str:
    parsed = urlparse(verification_url)
    params = parse_qs(parsed.query)
    return params["token"][0]


def _create_user_directly(
    db: Session,
    email: str = "user@example.com",
    display_name: str = "Test User",
    status: AccountStatus = AccountStatus.PENDING_VERIFICATION,
    verified_at: datetime | None = None,
    deleted_at: datetime | None = None,
) -> User:
    user = User(
        email=email,
        hashed_password=hash_password("StrongPassw0rd!"),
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


# ===========================================================================
# BATCH 1 POSTGRESQL CONSTRAINT ENFORCEMENT TESTS
# ===========================================================================

class TestBatch1DatabaseConstraints:
    """Verify Batch 1 fixes against real PostgreSQL constraints."""

    def test_display_name_backfill_handles_long_and_blank_full_names(self, db_session: Session):
        """Simulate the 0003 backfill SQL on >100-char and whitespace-only full_name rows."""
        db_session.execute(
            text(
                """
                CREATE TEMP TABLE tmp_users_backfill (
                    email VARCHAR(255) NOT NULL,
                    full_name VARCHAR(120) NOT NULL,
                    display_name VARCHAR(100)
                ) ON COMMIT DROP
                """
            )
        )
        long_full_name = "Dr. " + ("A" * 116)  # exactly 120 chars
        db_session.execute(
            text(
                """
                INSERT INTO tmp_users_backfill (email, full_name, display_name)
                VALUES
                    ('long@example.com', :long_name, NULL),
                    ('blank@example.com', '   ', NULL),
                    ('normal@example.com', '  Roshan Kumar  ', NULL)
                """
            ),
            {"long_name": long_full_name},
        )
        db_session.execute(
            text(
                """
                UPDATE tmp_users_backfill
                SET display_name = COALESCE(
                    NULLIF(
                        CASE
                            WHEN char_length(btrim(full_name)) > 100
                            THEN left(btrim(full_name), 97) || '...'
                            ELSE btrim(full_name)
                        END,
                        ''
                    ),
                    COALESCE(NULLIF(left(btrim(split_part(email, '@', 1)), 100), ''), 'User')
                )
                WHERE display_name IS NULL
                """
            )
        )
        rows = {
            r.email: (r.full_name, r.display_name)
            for r in db_session.execute(text("SELECT email, full_name, display_name FROM tmp_users_backfill"))
        }
        # full_name preserved untouched at 120 chars, display_name safely truncated to 100 chars
        assert len(rows["long@example.com"][0]) == 120
        assert len(rows["long@example.com"][1]) == 100
        assert rows["long@example.com"][1].endswith("...")
        # blank full_name falls back to email local-part
        assert rows["blank@example.com"][1] == "blank"
        # normal name gets trimmed
        assert rows["normal@example.com"][1] == "Roshan Kumar"

    def test_refresh_token_unique_successor_reference(self, db_session: Session):
        """Two predecessor refresh tokens must NOT point to the same successor token."""
        user = _create_user_directly(db_session, status=AccountStatus.ACTIVE, verified_at=datetime.now(timezone.utc))
        now = datetime.now(timezone.utc)
        sess = UserSession(user_id=user.id, expires_at=now + timedelta(days=30))
        db_session.add(sess)
        db_session.flush()

        t1 = RefreshToken(session_id=sess.id, token_hash=b"\x01" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        t2 = RefreshToken(session_id=sess.id, token_hash=b"\x02" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        t3 = RefreshToken(session_id=sess.id, token_hash=b"\x03" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        db_session.add_all([t1, t2, t3])
        db_session.commit()

        t1.consumed_at = now
        t1.replaced_by_token_id = t3.id
        db_session.commit()

        t2.consumed_at = now
        t2.replaced_by_token_id = t3.id
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

    def test_refresh_token_cross_session_successor_blocked(self, db_session: Session):
        """A refresh token's successor MUST belong to the exact same UserSession."""
        user = _create_user_directly(db_session, status=AccountStatus.ACTIVE, verified_at=datetime.now(timezone.utc))
        now = datetime.now(timezone.utc)
        sess_a = UserSession(user_id=user.id, expires_at=now + timedelta(days=30))
        sess_b = UserSession(user_id=user.id, expires_at=now + timedelta(days=30))
        db_session.add_all([sess_a, sess_b])
        db_session.flush()

        t_a = RefreshToken(session_id=sess_a.id, token_hash=b"\x11" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        t_b = RefreshToken(session_id=sess_b.id, token_hash=b"\x22" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        db_session.add_all([t_a, t_b])
        db_session.commit()

        t_a.consumed_at = now
        t_a.replaced_by_token_id = t_b.id
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

    def test_refresh_token_self_replacement_blocked(self, db_session: Session):
        """A refresh token cannot point to itself as its successor."""
        user = _create_user_directly(db_session, status=AccountStatus.ACTIVE, verified_at=datetime.now(timezone.utc))
        now = datetime.now(timezone.utc)
        sess = UserSession(user_id=user.id, expires_at=now + timedelta(days=30))
        db_session.add(sess)
        db_session.flush()

        t1 = RefreshToken(session_id=sess.id, token_hash=b"\x33" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        db_session.add(t1)
        db_session.commit()

        t1.consumed_at = now
        t1.replaced_by_token_id = t1.id
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

    def test_refresh_token_chain_direct_delete_blocked_but_session_cascade_works(self, db_session: Session):
        """Direct deletion of a referenced successor is rejected, while deleting parent session cascades cleanly."""
        user = _create_user_directly(db_session, status=AccountStatus.ACTIVE, verified_at=datetime.now(timezone.utc))
        now = datetime.now(timezone.utc)
        sess = UserSession(user_id=user.id, expires_at=now + timedelta(days=30))
        db_session.add(sess)
        db_session.flush()

        t1 = RefreshToken(session_id=sess.id, token_hash=b"\x41" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        t2 = RefreshToken(session_id=sess.id, token_hash=b"\x42" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        t3 = RefreshToken(session_id=sess.id, token_hash=b"\x43" * 32, issued_at=now, expires_at=now + timedelta(days=30))
        db_session.add_all([t1, t2, t3])
        db_session.flush()

        t1.consumed_at = now
        t1.replaced_by_token_id = t2.id
        t2.consumed_at = now
        t2.replaced_by_token_id = t3.id
        db_session.commit()

        # Verify ORM successor navigation works cleanly
        db_session.expire_all()
        loaded_t1 = db_session.scalar(select(RefreshToken).where(RefreshToken.id == t1.id))
        assert loaded_t1 is not None
        assert loaded_t1.successor is not None
        assert loaded_t1.successor.id == t2.id
        assert loaded_t1.successor.successor is not None
        assert loaded_t1.successor.successor.id == t3.id

        # Deleting t2 directly must fail because t1 references it
        db_session.delete(loaded_t1.successor)
        with pytest.raises(IntegrityError):
            db_session.commit()
        db_session.rollback()

        # Deleting parent UserSession cascades all tokens and satisfies deferred FK at commit
        loaded_sess = db_session.scalar(select(UserSession).where(UserSession.id == sess.id))
        db_session.delete(loaded_sess)
        db_session.commit()
        remaining = db_session.scalar(select(func.count()).select_from(RefreshToken))
        assert remaining == 0


# ===========================================================================
# REGISTRATION TESTS
# ===========================================================================

class TestUserRegistration:
    """Tests for POST /api/v1/auth/register."""

    def test_valid_registration(self, auth_client, db_session: Session, dev_email_service: LocalDevelopmentEmailService):
        response = auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "  Roshan Kumar  ",
                "email": "  Roshan.Kumar@Example.COM ",
                "password": "StrongPassw0rd!2026",
            },
        )
        assert response.status_code == 202
        body = response.json()
        assert "token" not in body
        assert "hashed_password" not in body
        assert "user_id" not in body

        user = db_session.scalar(select(User).where(User.email == "roshan.kumar@example.com"))
        assert user is not None
        assert user.display_name == "Roshan Kumar"
        assert user.full_name == "Roshan Kumar"
        assert user.status == AccountStatus.PENDING_VERIFICATION
        assert user.email_verified_at is None
        assert user.hashed_password.startswith("$argon2id$")
        assert user.hashed_password != "StrongPassw0rd!2026"
        assert verify_password("StrongPassw0rd!2026", user.hashed_password) is True
        assert verify_password("WrongPassword123!", user.hashed_password) is False

        tokens = db_session.scalars(select(AuthToken).where(AuthToken.user_id == user.id)).all()
        assert len(tokens) == 1
        token_rec = tokens[0]
        assert token_rec.purpose == AuthTokenPurpose.EMAIL_VERIFICATION
        assert token_rec.target_email == "roshan.kumar@example.com"
        assert token_rec.consumed_at is None
        assert token_rec.revoked_at is None
        assert len(token_rec.token_hash) == 32
        delta = token_rec.expires_at - token_rec.created_at
        assert timedelta(hours=23, minutes=59) <= delta <= timedelta(hours=24, minutes=1)

        outbox = dev_email_service.get_outbox()
        assert len(outbox) == 1
        assert outbox[0].to_email == "roshan.kumar@example.com"
        assert outbox[0].display_name == "Roshan Kumar"
        raw_token = _extract_token_from_url(outbox[0].verification_url)
        assert raw_token.encode("utf-8") != token_rec.token_hash
        assert hash_token(raw_token) == token_rec.token_hash

    @pytest.mark.parametrize(
        "payload",
        [
            {"email": "a@example.com", "password": "StrongPassw0rd!2026"},
            {"display_name": "Alice", "password": "StrongPassw0rd!2026"},
            {"display_name": "Alice", "email": "a@example.com"},
            {"display_name": "   ", "email": "a@example.com", "password": "StrongPassw0rd!2026"},
            {"display_name": "A" * 101, "email": "a@example.com", "password": "StrongPassw0rd!2026"},
        ],
    )
    def test_missing_or_invalid_registration_fields(self, auth_client, payload):
        resp = auth_client.post("/api/v1/auth/register", json=payload)
        assert resp.status_code == 422

    @pytest.mark.parametrize(
        "bad_email",
        ["not-an-email", "missing-domain@", "@example.com", "user@.com"],
    )
    def test_invalid_email(self, auth_client, bad_email):
        resp = auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "Alice",
                "email": bad_email,
                "password": "StrongPassw0rd!2026",
            },
        )
        assert resp.status_code == 422

    @pytest.mark.parametrize(
        "bad_password",
        [
            "short123",          # < 12 chars
            "           ",       # < 12 chars whitespace
            "            ",      # 12 spaces (whitespace-only)
            "X" * 129,           # > 128 chars
        ],
    )
    def test_invalid_or_short_password_never_echoed(self, auth_client, bad_password):
        resp = auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "Alice",
                "email": "alice@example.com",
                "password": bad_password,
            },
        )
        assert resp.status_code == 422
        assert bad_password not in resp.text

    def test_duplicate_email_and_normalization_no_enumeration_leak(
        self,
        auth_client,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        first_resp = auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "Alice",
                "email": "Alice@Example.com",
                "password": "FirstPassword123!",
            },
        )
        assert first_resp.status_code == 202
        user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
        assert user is not None
        original_hash = user.hashed_password

        dup_resp = auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "Alice Clone",
                "email": "  ALICE@example.com  ",
                "password": "DifferentPassword123!",
            },
        )
        assert dup_resp.status_code == first_resp.status_code
        assert dup_resp.json() == first_resp.json()

        # Must not create a second user, mutate password, or send a second email
        users = db_session.scalars(select(User)).all()
        assert len(users) == 1
        assert users[0].hashed_password == original_hash
        assert len(dev_email_service.get_outbox()) == 1

    def test_registration_survives_email_delivery_failure(
        self,
        db_session: Session,
        auth_client,
    ):
        class FailingEmailService(EmailService):
            def send_verification_email(self, to_email: str, display_name: str, verification_url: str) -> None:
                raise EmailDeliveryError("SMTP unreachable")

        from app.main import app
        from app.services.email_service import get_email_service
        app.dependency_overrides[get_email_service] = lambda: FailingEmailService()

        resp = auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "Resilient User",
                "email": "resilient@example.com",
                "password": "StrongPassw0rd!2026",
            },
        )
        assert resp.status_code == 202
        user = db_session.scalar(select(User).where(User.email == "resilient@example.com"))
        assert user is not None
        assert user.status == AccountStatus.PENDING_VERIFICATION
        token = db_session.scalar(select(AuthToken).where(AuthToken.user_id == user.id))
        assert token is not None


# ===========================================================================
# EMAIL VERIFICATION TESTS
# ===========================================================================

class TestEmailVerification:
    """Tests for POST /api/v1/auth/verify-email."""

    def test_valid_verification_and_revokes_other_tokens(
        self,
        auth_client,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "Verify Me",
                "email": "verify@example.com",
                "password": "StrongPassw0rd!2026",
            },
        )
        user = db_session.scalar(select(User).where(User.email == "verify@example.com"))
        assert user is not None

        # Seed a second older outstanding verification token to verify revocation on consumption
        extra_raw = generate_opaque_token()
        now = datetime.now(timezone.utc)
        extra_token = AuthToken(
            user_id=user.id,
            token_hash=hash_token(extra_raw),
            purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
            target_email="verify@example.com",
            created_at=now,
            expires_at=now + timedelta(hours=24),
        )
        db_session.add(extra_token)
        db_session.commit()

        raw_token = _extract_token_from_url(dev_email_service.get_outbox()[0].verification_url)
        resp = auth_client.post("/api/v1/auth/verify-email", json={"token": raw_token})
        assert resp.status_code == 200

        db_session.expire_all()
        updated_user = db_session.scalar(select(User).where(User.id == user.id))
        assert updated_user.status == AccountStatus.ACTIVE
        assert updated_user.email_verified_at is not None

        used = db_session.scalar(select(AuthToken).where(AuthToken.token_hash == hash_token(raw_token)))
        assert used.consumed_at is not None
        assert used.revoked_at is None

        other = db_session.scalar(select(AuthToken).where(AuthToken.id == extra_token.id))
        assert other.revoked_at is not None
        assert other.consumed_at is None

        # Reusing either the consumed token or the revoked token must fail
        reuse_resp = auth_client.post("/api/v1/auth/verify-email", json={"token": raw_token})
        assert reuse_resp.status_code == 400
        revoked_resp = auth_client.post("/api/v1/auth/verify-email", json={"token": extra_raw})
        assert revoked_resp.status_code == 400

    def test_invalid_unknown_token(self, auth_client):
        resp = auth_client.post(
            "/api/v1/auth/verify-email",
            json={"token": "nonexistent-random-token"},
        )
        assert resp.status_code == 400

    def test_expired_token_rejected(self, auth_client, db_session: Session):
        user = _create_user_directly(db_session, email="expired@example.com")
        raw = generate_opaque_token()
        past = datetime.now(timezone.utc) - timedelta(hours=25)
        token = AuthToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
            target_email="expired@example.com",
            created_at=past,
            expires_at=past + timedelta(hours=24),
        )
        db_session.add(token)
        db_session.commit()

        resp = auth_client.post("/api/v1/auth/verify-email", json={"token": raw})
        assert resp.status_code == 400

        db_session.expire_all()
        reloaded = db_session.scalar(select(User).where(User.id == user.id))
        assert reloaded.status == AccountStatus.PENDING_VERIFICATION
        assert reloaded.email_verified_at is None

    def test_revoked_token_rejected(self, auth_client, db_session: Session):
        user = _create_user_directly(db_session, email="revoked@example.com")
        raw = generate_opaque_token()
        now = datetime.now(timezone.utc)
        token = AuthToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
            target_email="revoked@example.com",
            created_at=now,
            expires_at=now + timedelta(hours=24),
            revoked_at=now,
        )
        db_session.add(token)
        db_session.commit()

        resp = auth_client.post("/api/v1/auth/verify-email", json={"token": raw})
        assert resp.status_code == 400

    def test_wrong_token_purpose_rejected(self, auth_client, db_session: Session):
        user = _create_user_directly(db_session, email="reset@example.com")
        raw = generate_opaque_token()
        now = datetime.now(timezone.utc)
        token = AuthToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            purpose=AuthTokenPurpose.PASSWORD_RESET,
            target_email=None,
            created_at=now,
            expires_at=now + timedelta(minutes=30),
        )
        db_session.add(token)
        db_session.commit()

        resp = auth_client.post("/api/v1/auth/verify-email", json={"token": raw})
        assert resp.status_code == 400

    def test_email_mismatch_rejected(self, auth_client, db_session: Session):
        user = _create_user_directly(db_session, email="current@example.com")
        raw = generate_opaque_token()
        now = datetime.now(timezone.utc)
        token = AuthToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
            target_email="old@example.com",
            created_at=now,
            expires_at=now + timedelta(hours=24),
        )
        db_session.add(token)
        db_session.commit()

        resp = auth_client.post("/api/v1/auth/verify-email", json={"token": raw})
        assert resp.status_code == 400
        db_session.expire_all()
        assert db_session.scalar(select(User).where(User.id == user.id)).status == AccountStatus.PENDING_VERIFICATION


# ===========================================================================
# RESEND VERIFICATION TESTS
# ===========================================================================

class TestResendVerification:
    """Tests for POST /api/v1/auth/resend-verification."""

    def test_resend_for_unverified_account_revokes_previous(
        self,
        auth_client,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        auth_client.post(
            "/api/v1/auth/register",
            json={
                "display_name": "Resend User",
                "email": "resend@example.com",
                "password": "StrongPassw0rd!2026",
            },
        )
        first_token = _extract_token_from_url(dev_email_service.get_outbox()[0].verification_url)

        resp = auth_client.post(
            "/api/v1/auth/resend-verification",
            json={"email": "  RESEND@example.com "},
        )
        assert resp.status_code == 202
        assert len(dev_email_service.get_outbox()) == 2
        second_token = _extract_token_from_url(dev_email_service.get_outbox()[1].verification_url)
        assert second_token != first_token

        # Old token must be revoked and rejected
        assert auth_client.post("/api/v1/auth/verify-email", json={"token": first_token}).status_code == 400
        # New token must succeed
        assert auth_client.post("/api/v1/auth/verify-email", json={"token": second_token}).status_code == 200

    def test_resend_for_verified_and_unknown_emails_generic_and_silent(
        self,
        auth_client,
        db_session: Session,
        dev_email_service: LocalDevelopmentEmailService,
    ):
        _create_user_directly(
            db_session,
            email="verified@example.com",
            status=AccountStatus.ACTIVE,
            verified_at=datetime.now(timezone.utc),
        )

        resp_verified = auth_client.post(
            "/api/v1/auth/resend-verification",
            json={"email": "verified@example.com"},
        )
        resp_unknown = auth_client.post(
            "/api/v1/auth/resend-verification",
            json={"email": "doesnotexist@example.com"},
        )

        assert resp_verified.status_code == 202
        assert resp_unknown.status_code == 202
        assert resp_verified.json() == resp_unknown.json()
        assert len(dev_email_service.get_outbox()) == 0
        assert db_session.scalar(select(func.count()).select_from(AuthToken)) == 0

    def test_resend_survives_email_delivery_failure(self, auth_client, db_session: Session):
        user = _create_user_directly(db_session, email="mailfail@example.com")

        class FailingEmailService(EmailService):
            def send_verification_email(self, to_email: str, display_name: str, verification_url: str) -> None:
                raise EmailDeliveryError("Provider down")

        from app.main import app
        from app.services.email_service import get_email_service
        app.dependency_overrides[get_email_service] = lambda: FailingEmailService()

        resp = auth_client.post(
            "/api/v1/auth/resend-verification",
            json={"email": "mailfail@example.com"},
        )
        assert resp.status_code == 202
        tokens = db_session.scalars(select(AuthToken).where(AuthToken.user_id == user.id)).all()
        assert len(tokens) == 1

    def test_resend_rate_limiting(self, auth_client, db_session: Session):
        _create_user_directly(db_session, email="ratelimit@example.com")
        max_req = settings.RESEND_VERIFICATION_RATE_LIMIT_MAX_REQUESTS

        for _ in range(max_req):
            r = auth_client.post(
                "/api/v1/auth/resend-verification",
                json={"email": "ratelimit@example.com"},
            )
            assert r.status_code == 202

        blocked = auth_client.post(
            "/api/v1/auth/resend-verification",
            json={"email": "ratelimit@example.com"},
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


# ===========================================================================
# EMAIL SERVICE & ACCOUNT ACCESS GUARD TESTS
# ===========================================================================

class TestEmailServiceAndAccountGuards:
    """Tests for production safety of EmailService and PART F access restrictions."""

    def test_production_config_forbids_local_email_capture(self):
        with pytest.raises(ValidationError):
            Settings(
                ENVIRONMENT="production",
                POSTGRES_DB="x",
                POSTGRES_USER="u",
                POSTGRES_PASSWORD="p",
                EMAIL_BACKEND="local",
                EMAIL_DEV_CAPTURE_ENABLED=True,
            )

        with pytest.raises(ValidationError):
            Settings(
                ENVIRONMENT="production",
                POSTGRES_DB="x",
                POSTGRES_USER="u",
                POSTGRES_PASSWORD="p",
                EMAIL_BACKEND="provider",
                EMAIL_DEV_CAPTURE_ENABLED=True,
            )

    def test_provider_email_service_stub_raises_without_credentials(self):
        provider = ProviderEmailService()
        with pytest.raises(EmailDeliveryError):
            provider.send_verification_email("a@b.com", "Alice", "http://localhost:5173/verify-email?token=abc")

    def test_unverified_and_inactive_users_blocked_from_auth_and_clinical_access(self, db_session: Session):
        unverified = _create_user_directly(
            db_session,
            email="unverified@example.com",
            status=AccountStatus.PENDING_VERIFICATION,
            verified_at=None,
        )
        deactivated = _create_user_directly(
            db_session,
            email="deactivated@example.com",
            status=AccountStatus.DEACTIVATED,
            verified_at=datetime.now(timezone.utc),
        )
        deleted = _create_user_directly(
            db_session,
            email="deleted@example.com",
            status=AccountStatus.ACTIVE,
            verified_at=datetime.now(timezone.utc),
            deleted_at=datetime.now(timezone.utc),
        )

        for blocked_user in (unverified, deactivated, deleted):
            with pytest.raises(AccountAccessError) as exc1:
                ensure_user_can_authenticate(blocked_user)
            assert exc1.value.status_code == 403

            with pytest.raises(AccountAccessError) as exc2:
                ensure_user_can_access_clinical_resources(blocked_user)
            assert exc2.value.status_code == 403

    def test_verified_user_still_requires_family_and_profile_acl(self, db_session: Session):
        """Verified ACTIVE status does NOT bypass FamilyMember + PatientProfileAccess checks (even with linked_user_id)."""
        now = datetime.now(timezone.utc)
        owner = _create_user_directly(db_session, email="owner@example.com", status=AccountStatus.ACTIVE, verified_at=now)
        linked_user = _create_user_directly(db_session, email="linked@example.com", status=AccountStatus.ACTIVE, verified_at=now)
        viewer_user = _create_user_directly(db_session, email="viewer@example.com", status=AccountStatus.ACTIVE, verified_at=now)

        family = Family(name="Test Family", created_by_user_id=owner.id)
        db_session.add(family)
        db_session.flush()

        db_session.add_all([
            FamilyMember(family_id=family.id, user_id=owner.id, role=FamilyRole.OWNER),
            FamilyMember(family_id=family.id, user_id=viewer_user.id, role=FamilyRole.MEMBER),
        ])
        profile = PatientProfile(
            family_id=family.id,
            linked_user_id=linked_user.id,
            created_by_user_id=owner.id,
            first_name="Patient",
            last_name="One",
        )
        db_session.add(profile)
        db_session.flush()

        db_session.add(
            PatientProfileAccess(
                family_id=family.id,
                profile_id=profile.id,
                user_id=viewer_user.id,
                access_level=ProfileAccessLevel.VIEWER,
                granted_by_user_id=owner.id,
            )
        )
        db_session.commit()

        # Linked user without FamilyMember or ACL must be denied
        with pytest.raises(ClinicalAuthorizationError) as exc_linked:
            require_patient_profile_access(db_session, linked_user, profile.id, {ProfileAccessLevel.VIEWER})
        assert exc_linked.value.status_code == 403

        # Viewer can read, but cannot edit
        grant = require_patient_profile_access(db_session, viewer_user, profile.id, {ProfileAccessLevel.VIEWER, ProfileAccessLevel.EDITOR})
        assert grant.access_level == ProfileAccessLevel.VIEWER

        with pytest.raises(ClinicalAuthorizationError):
            require_patient_profile_access(db_session, viewer_user, profile.id, {ProfileAccessLevel.EDITOR, ProfileAccessLevel.MANAGING_GUARDIAN})

