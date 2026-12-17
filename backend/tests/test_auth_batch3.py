"""Comprehensive tests for MediVault Authentication Batch 3:
Login, JWT Access Tokens, Refresh Token Rotation, Reuse Detection,
Auth Dependency, Secure Cookies, and CSRF Protection.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
import time
import uuid

from fastapi import APIRouter, Depends
from fastapi.testclient import TestClient
import jwt as pyjwt
from pydantic import ValidationError
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, settings
from app.core.cookies import set_auth_cookies
from app.core.csrf import generate_csrf_token, verify_csrf_token_signature
from app.core.database import get_db
from app.core.dependencies import (
    get_current_session,
    get_current_user,
    require_authenticated_csrf_user,
)
from app.core.jwt import (
    InvalidAccessTokenError,
    create_access_token,
    decode_access_token,
)
from app.core.security import hash_password, hash_token
from app.main import app as fastapi_app
from app.models import (
    AccountStatus,
    AuditLog,
    AuditOutcome,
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
from app.services.auth_guards import ClinicalAuthorizationError, require_patient_profile_access


def _create_verified_user(
    db: Session,
    email: str = "verified@example.com",
    password: str = "StrongPassw0rd!2026",
    display_name: str = "Verified User",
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


def _bootstrap_csrf(client: TestClient) -> str:
    resp = client.get("/api/v1/auth/csrf")
    assert resp.status_code == 200
    token = resp.json()["csrf_token"]
    assert settings.CSRF_COOKIE_NAME in client.cookies
    return token


def _login_with_csrf(
    client: TestClient,
    email: str,
    password: str,
    origin: str = "http://localhost:5173",
):
    csrf_token = _bootstrap_csrf(client)
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={
            settings.CSRF_HEADER_NAME: csrf_token,
            "Origin": origin,
        },
    )
    return resp, csrf_token


# ===========================================================================
# LOGIN TESTS (PART B)
# ===========================================================================

class TestLoginEndpoint:
    """Tests for POST /api/v1/auth/login."""

    def test_valid_login_creates_session_hashed_refresh_and_sets_cookies(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_verified_user(
            db_session,
            email="alice@example.com",
            password="ValidPassword!2026",
            display_name="Alice",
        )

        resp, _ = _login_with_csrf(auth_client, "  ALICE@Example.com ", "ValidPassword!2026")
        assert resp.status_code == 200
        body = resp.json()

        # Must return safe user info and NEVER raw tokens or password hashes
        assert body["user"]["email"] == "alice@example.com"
        assert body["user"]["display_name"] == "Alice"
        assert "access_token" not in body
        assert "refresh_token" not in body
        assert "hashed_password" not in body["user"]
        assert "ValidPassword!2026" not in resp.text

        # Cookies must be set
        raw_access = auth_client.cookies.get(settings.ACCESS_COOKIE_NAME, path=settings.ACCESS_COOKIE_PATH)
        raw_refresh = auth_client.cookies.get(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH)
        assert raw_access is not None
        assert raw_refresh is not None

        # Verify session created with exact 30-day expiry
        sessions = db_session.scalars(select(UserSession).where(UserSession.user_id == user.id)).all()
        assert len(sessions) == 1
        sess = sessions[0]
        assert sess.revoked_at is None
        assert (sess.expires_at - sess.created_at) == timedelta(days=30)
        assert sess.last_used_at == sess.created_at

        # Verify refresh token stored ONLY as SHA-256 hash
        tokens = db_session.scalars(select(RefreshToken).where(RefreshToken.session_id == sess.id)).all()
        assert len(tokens) == 1
        assert tokens[0].token_hash == hash_token(raw_refresh)
        assert tokens[0].token_hash != raw_refresh.encode("utf-8")
        assert tokens[0].expires_at == sess.expires_at

        # Verify JWT claims
        claims = decode_access_token(raw_access)
        assert claims.user_id == user.id
        assert claims.session_id == sess.id

    def test_invalid_email_and_password_generic_response(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_verified_user(db_session, email="real@example.com", password="CorrectPassword!2026")

        wrong_email_resp, _ = _login_with_csrf(auth_client, "nobody@example.com", "CorrectPassword!2026")
        wrong_pw_resp, _ = _login_with_csrf(auth_client, "real@example.com", "WrongPassword!2026")

        assert wrong_email_resp.status_code == 401
        assert wrong_pw_resp.status_code == 401
        assert wrong_email_resp.json() == wrong_pw_resp.json()
        assert "WrongPassword!2026" not in wrong_pw_resp.text
        assert db_session.scalar(select(func.count()).select_from(UserSession)) == 0

    def test_unverified_deactivated_and_deleted_accounts_rejected(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_verified_user(
            db_session,
            email="pending@example.com",
            password="ValidPassword!2026",
            status=AccountStatus.PENDING_VERIFICATION,
            verified_at=None,
        )
        _create_verified_user(
            db_session,
            email="deactivated@example.com",
            password="ValidPassword!2026",
            status=AccountStatus.DEACTIVATED,
            verified_at=datetime.now(timezone.utc),
        )
        _create_verified_user(
            db_session,
            email="deleted@example.com",
            password="ValidPassword!2026",
            status=AccountStatus.ACTIVE,
            verified_at=datetime.now(timezone.utc),
            deleted_at=datetime.now(timezone.utc),
        )

        r_pending, _ = _login_with_csrf(auth_client, "pending@example.com", "ValidPassword!2026")
        r_deact, _ = _login_with_csrf(auth_client, "deactivated@example.com", "ValidPassword!2026")
        r_deleted, _ = _login_with_csrf(auth_client, "deleted@example.com", "ValidPassword!2026")

        assert r_pending.status_code == 403
        assert r_deact.status_code == 403
        assert r_deleted.status_code == 401
        assert db_session.scalar(select(func.count()).select_from(UserSession)) == 0

    def test_login_rate_limiting(self, auth_client: TestClient, db_session: Session):
        _create_verified_user(db_session, email="ratelimit@example.com", password="ValidPassword!2026")
        csrf = _bootstrap_csrf(auth_client)

        for _ in range(settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS):
            r = auth_client.post(
                "/api/v1/auth/login",
                json={"email": "ratelimit@example.com", "password": "WrongPassword!2026"},
                headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
            )
            assert r.status_code == 401

        blocked = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "ratelimit@example.com", "password": "ValidPassword!2026"},
            headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
        )
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers

    def test_multiple_devices_maintain_independent_sessions(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_verified_user(db_session, email="multi@example.com", password="ValidPassword!2026")

        # Device 1 login
        r1, _ = _login_with_csrf(auth_client, "multi@example.com", "ValidPassword!2026")
        assert r1.status_code == 200
        s1_jwt = auth_client.cookies.get(settings.ACCESS_COOKIE_NAME, path=settings.ACCESS_COOKIE_PATH)
        s1_id = decode_access_token(s1_jwt).session_id

        # Device 2 login using a fresh client
        with TestClient(fastapi_app) as client2:
            r2, _ = _login_with_csrf(client2, "multi@example.com", "ValidPassword!2026")
            assert r2.status_code == 200
            s2_jwt = client2.cookies.get(settings.ACCESS_COOKIE_NAME, path=settings.ACCESS_COOKIE_PATH)
            s2_id = decode_access_token(s2_jwt).session_id

        assert s1_id != s2_id
        sessions = db_session.scalars(select(UserSession).where(UserSession.user_id == user.id)).all()
        assert len(sessions) == 2

        # Revoking s1 must leave s2 active
        s1_db = db_session.scalar(select(UserSession).where(UserSession.id == s1_id))
        s1_db.revoked_at = datetime.now(timezone.utc)
        s1_db.revoke_reason = "single_device_revoked"
        db_session.commit()

        s2_db = db_session.scalar(select(UserSession).where(UserSession.id == s2_id))
        assert s2_db.revoked_at is None


# ===========================================================================
# JWT VALIDATION TESTS (PART C)
# ===========================================================================

class TestJWTValidation:
    """Tests for JWT claims, signature, issuer, audience, algorithm, and expiry."""

    def test_valid_jwt_claims_and_no_pii(self):
        uid = uuid.uuid4()
        sid = uuid.uuid4()
        now = datetime.now(timezone.utc)
        token = create_access_token(user_id=uid, session_id=sid, now=now)

        claims = decode_access_token(token)
        assert claims.user_id == uid
        assert claims.session_id == sid
        assert claims.token_type == "access"
        assert claims.expires_at - claims.issued_at == timedelta(minutes=15)

        raw_payload = pyjwt.decode(
            token,
            settings.effective_jwt_secret,
            algorithms=[settings.JWT_ALGORITHM],
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
        )
        assert set(raw_payload.keys()) == {"sub", "sid", "type", "iat", "exp", "jti", "iss", "aud"}

    def test_expired_jwt_rejected(self):
        uid = uuid.uuid4()
        sid = uuid.uuid4()
        past = datetime.now(timezone.utc) - timedelta(minutes=20)
        token = create_access_token(user_id=uid, session_id=sid, now=past)
        with pytest.raises(InvalidAccessTokenError):
            decode_access_token(token)

    def test_invalid_signature_rejected(self):
        now = datetime.now(timezone.utc)
        bad_token = pyjwt.encode(
            {
                "sub": str(uuid.uuid4()),
                "sid": str(uuid.uuid4()),
                "type": "access",
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=15)).timestamp()),
                "jti": str(uuid.uuid4()),
                "iss": settings.JWT_ISSUER,
                "aud": settings.JWT_AUDIENCE,
            },
            "wrong-signing-secret-key-not-matching",
            algorithm="HS256",
        )
        with pytest.raises(InvalidAccessTokenError):
            decode_access_token(bad_token)

    def test_incorrect_issuer_and_audience_rejected(self):
        now = datetime.now(timezone.utc)
        base_claims = {
            "sub": str(uuid.uuid4()),
            "sid": str(uuid.uuid4()),
            "type": "access",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=15)).timestamp()),
            "jti": str(uuid.uuid4()),
            "iss": settings.JWT_ISSUER,
            "aud": settings.JWT_AUDIENCE,
        }
        wrong_iss = pyjwt.encode(
            {**base_claims, "iss": "other-issuer"},
            settings.effective_jwt_secret,
            algorithm=settings.JWT_ALGORITHM,
        )
        wrong_aud = pyjwt.encode(
            {**base_claims, "aud": "other-audience"},
            settings.effective_jwt_secret,
            algorithm=settings.JWT_ALGORITHM,
        )
        with pytest.raises(InvalidAccessTokenError):
            decode_access_token(wrong_iss)
        with pytest.raises(InvalidAccessTokenError):
            decode_access_token(wrong_aud)

    def test_incorrect_token_type_rejected(self):
        now = datetime.now(timezone.utc)
        wrong_type = pyjwt.encode(
            {
                "sub": str(uuid.uuid4()),
                "sid": str(uuid.uuid4()),
                "type": "refresh",
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=15)).timestamp()),
                "jti": str(uuid.uuid4()),
                "iss": settings.JWT_ISSUER,
                "aud": settings.JWT_AUDIENCE,
            },
            settings.effective_jwt_secret,
            algorithm=settings.JWT_ALGORITHM,
        )
        with pytest.raises(InvalidAccessTokenError):
            decode_access_token(wrong_type)

    def test_unexpected_or_none_algorithm_rejected(self):
        now = datetime.now(timezone.utc)
        claims = {
            "sub": str(uuid.uuid4()),
            "sid": str(uuid.uuid4()),
            "type": "access",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=15)).timestamp()),
            "jti": str(uuid.uuid4()),
            "iss": settings.JWT_ISSUER,
            "aud": settings.JWT_AUDIENCE,
        }
        alg_none = pyjwt.encode(claims, "", algorithm="none")
        alg_hs512 = pyjwt.encode(claims, settings.effective_jwt_secret, algorithm="HS512")

        with pytest.raises(InvalidAccessTokenError):
            decode_access_token(alg_none)
        with pytest.raises(InvalidAccessTokenError):
            decode_access_token(alg_hs512)


# ===========================================================================
# AUTHENTICATION DEPENDENCY TESTS (PART E)
# ===========================================================================

class TestAuthenticationDependency:
    """Tests for reusable cookie auth dependency and immediate session revocation."""

    @pytest.fixture
    def protected_router_client(self, auth_client: TestClient):
        """Mount temporary protected test endpoints on fastapi_app during test."""
        test_router = APIRouter(prefix="/api/v1/_test_protected")

        @test_router.get("/me")
        def protected_read(user: User = Depends(get_current_user), sess: UserSession = Depends(get_current_session)):
            return {"user_id": str(user.id), "session_id": str(sess.id)}

        @test_router.post("/action")
        def protected_write(user: User = Depends(require_authenticated_csrf_user)):
            return {"ok": True, "user_id": str(user.id)}

        fastapi_app.include_router(test_router)
        try:
            yield auth_client
        finally:
            fastapi_app.routes[:] = [
                r for r in fastapi_app.routes
                if not getattr(r, "path", "").startswith("/api/v1/_test_protected")
            ]

    def test_protected_endpoint_rejects_unauthenticated_and_revoked_session_immediately(
        self, protected_router_client: TestClient, db_session: Session
    ):
        assert protected_router_client.get("/api/v1/_test_protected/me").status_code == 401

        user = _create_verified_user(db_session, email="authdep@example.com", password="ValidPassword!2026")
        r_login, csrf = _login_with_csrf(protected_router_client, "authdep@example.com", "ValidPassword!2026")
        assert r_login.status_code == 200

        # Valid session + JWT succeeds immediately
        r_me = protected_router_client.get("/api/v1/_test_protected/me")
        assert r_me.status_code == 200
        session_id = uuid.UUID(r_me.json()["session_id"])

        # State-changing protected endpoint requires CSRF
        assert protected_router_client.post("/api/v1/_test_protected/action").status_code == 403
        assert protected_router_client.post(
            "/api/v1/_test_protected/action",
            headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
        ).status_code == 200

        # Revoke session in DB while JWT is still fresh (~15m left) -> rejected IMMEDIATELY
        sess = db_session.scalar(select(UserSession).where(UserSession.id == session_id))
        sess.revoked_at = datetime.now(timezone.utc)
        sess.revoke_reason = "revoked_by_test"
        db_session.commit()

        assert protected_router_client.get("/api/v1/_test_protected/me").status_code == 401


# ===========================================================================
# REFRESH TOKEN ROTATION & REUSE DETECTION TESTS (PART D)
# ===========================================================================

class TestRefreshTokenRotation:
    """Tests for POST /api/v1/auth/refresh."""

    def test_successful_rotation_preserves_session_expiry_and_links_successor(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_verified_user(db_session, email="rot@example.com", password="ValidPassword!2026")
        _, csrf = _login_with_csrf(auth_client, "rot@example.com", "ValidPassword!2026")

        old_refresh = auth_client.cookies.get(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH)
        sess = db_session.scalar(select(UserSession).where(UserSession.user_id == user.id))
        original_expires_at = sess.expires_at
        original_last_used = sess.last_used_at

        time.sleep(0.02)
        resp = auth_client.post(
            "/api/v1/auth/refresh",
            headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
        )
        assert resp.status_code == 200
        assert "refresh_token" not in resp.json()
        assert "access_token" not in resp.json()

        new_refresh = auth_client.cookies.get(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH)
        assert new_refresh is not None
        assert new_refresh != old_refresh

        db_session.expire_all()
        old_rec = db_session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(old_refresh)))
        new_rec = db_session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(new_refresh)))
        assert old_rec is not None and new_rec is not None
        assert old_rec.consumed_at is not None
        assert old_rec.replaced_by_token_id == new_rec.id
        assert old_rec.session_id == new_rec.session_id == sess.id
        assert new_rec.consumed_at is None
        assert new_rec.revoked_at is None

        # Absolute 30-day deadline must NOT be extended; last_used_at updated
        reloaded_sess = db_session.scalar(select(UserSession).where(UserSession.id == sess.id))
        assert reloaded_sess.expires_at == original_expires_at
        assert new_rec.expires_at == original_expires_at
        assert reloaded_sess.last_used_at > original_last_used

    def test_reuse_detection_revokes_session_blocks_current_token_and_logs_audit(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_verified_user(db_session, email="reuse@example.com", password="ValidPassword!2026")
        _, csrf = _login_with_csrf(auth_client, "reuse@example.com", "ValidPassword!2026")
        stolen_old_refresh = auth_client.cookies.get(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH)

        # Legitimate rotation issues token #2
        r1 = auth_client.post(
            "/api/v1/auth/refresh",
            headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
        )
        assert r1.status_code == 200
        legit_new_refresh = auth_client.cookies.get(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH)

        # Replay stolen token #1 -> must revoke session + token #2 + record audit log
        auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, stolen_old_refresh, path=settings.REFRESH_COOKIE_PATH)
        r_reuse = auth_client.post(
            "/api/v1/auth/refresh",
            headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
        )
        assert r_reuse.status_code == 401

        db_session.expire_all()
        sess = db_session.scalar(select(UserSession).where(UserSession.user_id == user.id))
        assert sess.revoked_at is not None
        assert sess.revoke_reason == "refresh_token_reuse_detected"

        tok2 = db_session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(legit_new_refresh)))
        assert tok2.revoked_at is not None

        audit = db_session.scalar(
            select(AuditLog).where(
                AuditLog.user_id == user.id,
                AuditLog.action == "auth.refresh_token_reuse_detected",
            )
        )
        assert audit is not None
        assert audit.outcome == AuditOutcome.DENIED

        # Even presenting legit token #2 afterward must fail because session is revoked
        auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, legit_new_refresh, path=settings.REFRESH_COOKIE_PATH)
        r_after = auth_client.post(
            "/api/v1/auth/refresh",
            headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
        )
        assert r_after.status_code == 401

    def test_expired_and_revoked_tokens_and_sessions_cannot_refresh(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_verified_user(db_session, email="exp@example.com", password="ValidPassword!2026")
        csrf = _bootstrap_csrf(auth_client)
        now = datetime.now(timezone.utc)

        # Case 1: Expired refresh token
        s1 = UserSession(user_id=user.id, created_at=now - timedelta(days=2), last_used_at=now - timedelta(days=2), expires_at=now + timedelta(days=28))
        db_session.add(s1)
        db_session.flush()
        raw_exp_tok = "expired-refresh-token-1"
        db_session.add(RefreshToken(session_id=s1.id, token_hash=hash_token(raw_exp_tok), issued_at=now - timedelta(days=2), expires_at=now - timedelta(minutes=1)))
        db_session.commit()

        auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, raw_exp_tok, path=settings.REFRESH_COOKIE_PATH)
        assert auth_client.post("/api/v1/auth/refresh", headers={settings.CSRF_HEADER_NAME: csrf}).status_code == 401

        # Case 2: Revoked refresh token
        raw_rev_tok = "revoked-refresh-token-1"
        db_session.add(RefreshToken(session_id=s1.id, token_hash=hash_token(raw_rev_tok), issued_at=now, expires_at=s1.expires_at, revoked_at=now))
        db_session.commit()
        auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, raw_rev_tok, path=settings.REFRESH_COOKIE_PATH)
        assert auth_client.post("/api/v1/auth/refresh", headers={settings.CSRF_HEADER_NAME: csrf}).status_code == 401

        # Case 3: Expired session
        s_exp = UserSession(user_id=user.id, created_at=now - timedelta(days=31), last_used_at=now - timedelta(days=1), expires_at=now - timedelta(minutes=1))
        db_session.add(s_exp)
        db_session.flush()
        raw_s_exp = "sess-expired-tok"
        db_session.add(RefreshToken(session_id=s_exp.id, token_hash=hash_token(raw_s_exp), issued_at=now - timedelta(days=1), expires_at=now + timedelta(days=1)))
        db_session.commit()
        auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, raw_s_exp, path=settings.REFRESH_COOKIE_PATH)
        assert auth_client.post("/api/v1/auth/refresh", headers={settings.CSRF_HEADER_NAME: csrf}).status_code == 401

        # Case 4: Revoked session
        s_rev = UserSession(user_id=user.id, created_at=now, last_used_at=now, expires_at=now + timedelta(days=30), revoked_at=now, revoke_reason="manual")
        db_session.add(s_rev)
        db_session.flush()
        raw_s_rev = "sess-revoked-tok"
        db_session.add(RefreshToken(session_id=s_rev.id, token_hash=hash_token(raw_s_rev), issued_at=now, expires_at=s_rev.expires_at))
        db_session.commit()
        auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, raw_s_rev, path=settings.REFRESH_COOKIE_PATH)
        assert auth_client.post("/api/v1/auth/refresh", headers={settings.CSRF_HEADER_NAME: csrf}).status_code == 401

    def test_ineligible_account_cannot_refresh(self, auth_client: TestClient, db_session: Session):
        user = _create_verified_user(db_session, email="inelig@example.com", password="ValidPassword!2026")
        _, csrf = _login_with_csrf(auth_client, "inelig@example.com", "ValidPassword!2026")

        # Deactivate user after login
        user.status = AccountStatus.DEACTIVATED
        db_session.commit()

        resp = auth_client.post(
            "/api/v1/auth/refresh",
            headers={settings.CSRF_HEADER_NAME: csrf, "Origin": "http://localhost:5173"},
        )
        assert resp.status_code == 401

    def test_concurrent_refresh_attempts_only_one_succeeds_and_triggers_reuse(
        self, auth_client: TestClient, db_session: Session, test_engine
    ):
        user = _create_verified_user(db_session, email="conc@example.com", password="ValidPassword!2026")
        _, csrf = _login_with_csrf(auth_client, "conc@example.com", "ValidPassword!2026")
        raw_refresh = auth_client.cookies.get(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH)
        csrf_cookie = auth_client.cookies.get(settings.CSRF_COOKIE_NAME)

        ThreadSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
        barrier = Barrier(2)

        def _worker() -> int:
            # Each thread uses its own PostgreSQL Session via dependency override
            from app.services.auth_service import RefreshTokenError, rotate_refresh_token
            sess_db = ThreadSessionLocal()
            try:
                barrier.wait(timeout=5)
                try:
                    rotate_refresh_token(
                        db=sess_db,
                        raw_refresh_token=raw_refresh,
                        client_ip="127.0.0.1",
                        user_agent="concurrent-test",
                    )
                    return 200
                except RefreshTokenError:
                    return 401
            finally:
                sess_db.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_worker)
            f2 = pool.submit(_worker)
            statuses = sorted([f1.result(), f2.result()])

        assert statuses == [200, 401]
        db_session.expire_all()
        sess = db_session.scalar(select(UserSession).where(UserSession.user_id == user.id))
        tokens = db_session.scalars(select(RefreshToken).where(RefreshToken.session_id == sess.id)).all()
        # Only one successor created, and the losing concurrent replay revoked the session
        assert len(tokens) == 2
        assert sess.revoked_at is not None
        assert sess.revoke_reason == "refresh_token_reuse_detected"


# ===========================================================================
# COOKIES & CSRF TESTS (PART F & G)
# ===========================================================================

class TestCookiesAndCSRF:
    """Tests for HttpOnly/Secure cookie attributes, paths, and CSRF protection."""

    def test_cookie_attributes_and_paths_in_login_response(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_verified_user(db_session, email="cookies@example.com", password="ValidPassword!2026")
        resp, _ = _login_with_csrf(auth_client, "cookies@example.com", "ValidPassword!2026")
        assert resp.status_code == 200

        set_cookies = resp.headers.get_list("set-cookie")
        access_header = next(h for h in set_cookies if h.startswith(f"{settings.ACCESS_COOKIE_NAME}="))
        refresh_header = next(h for h in set_cookies if h.startswith(f"{settings.REFRESH_COOKIE_NAME}="))

        assert "HttpOnly" in access_header
        assert f"Path={settings.ACCESS_COOKIE_PATH}" in access_header
        assert "SameSite=lax" in access_header.lower() or "samesite=lax" in access_header.lower()

        assert "HttpOnly" in refresh_header
        assert f"Path={settings.REFRESH_COOKIE_PATH}" in refresh_header
        assert "SameSite=lax" in refresh_header.lower() or "samesite=lax" in refresh_header.lower()

    def test_production_cookie_secure_flag_enforced(self, monkeypatch):
        with pytest.raises(ValidationError):
            Settings(
                ENVIRONMENT="production",
                POSTGRES_DB="x",
                POSTGRES_USER="u",
                POSTGRES_PASSWORD="p",
                EMAIL_BACKEND="provider",
                EMAIL_DEV_CAPTURE_ENABLED=False,
                JWT_SECRET_KEY="A" * 40,
                CSRF_SECRET_KEY="B" * 40,
                COOKIE_SECURE=False,
            )

        prod_settings = Settings(
            ENVIRONMENT="production",
            POSTGRES_DB="x",
            POSTGRES_USER="u",
            POSTGRES_PASSWORD="p",
            EMAIL_BACKEND="provider",
            EMAIL_DEV_CAPTURE_ENABLED=False,
            JWT_SECRET_KEY="A" * 40,
            CSRF_SECRET_KEY="B" * 40,
        )
        assert prod_settings.cookie_secure is True

        # Verify set_auth_cookies uses settings.cookie_secure
        from fastapi import Response
        monkeypatch.setattr("app.core.cookies.settings", prod_settings)
        resp = Response()
        set_auth_cookies(resp, "acc", "ref")
        headers = resp.headers.getlist("set-cookie")
        assert all("Secure" in h for h in headers)
        assert all("HttpOnly" in h for h in headers)

    def test_csrf_missing_invalid_origin_and_tampered_tokens_rejected(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_verified_user(db_session, email="csrf@example.com", password="ValidPassword!2026")
        valid_csrf = _bootstrap_csrf(auth_client)

        # Missing CSRF header -> 403
        r_missing = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": "ValidPassword!2026"},
            headers={"Origin": "http://localhost:5173"},
        )
        assert r_missing.status_code == 403

        # Mismatched / invalid CSRF token -> 403
        r_bad_csrf = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": "ValidPassword!2026"},
            headers={settings.CSRF_HEADER_NAME: "tampered.0.deadbeef", "Origin": "http://localhost:5173"},
        )
        assert r_bad_csrf.status_code == 403

        # Unsigned double-submit attempt (cookie == header, invalid HMAC) -> 403
        auth_client.cookies.set(settings.CSRF_COOKIE_NAME, "unsigned-value")
        r_forged = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": "ValidPassword!2026"},
            headers={settings.CSRF_HEADER_NAME: "unsigned-value", "Origin": "http://localhost:5173"},
        )
        assert r_forged.status_code == 403

        # Invalid Origin even with valid CSRF token -> 403
        auth_client.cookies.set(settings.CSRF_COOKIE_NAME, valid_csrf)
        r_bad_origin = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": "ValidPassword!2026"},
            headers={settings.CSRF_HEADER_NAME: valid_csrf, "Origin": "https://evil.example.com"},
        )
        assert r_bad_origin.status_code == 403

        # Valid Origin + valid signed CSRF passes
        r_ok = auth_client.post(
            "/api/v1/auth/login",
            json={"email": "csrf@example.com", "password": "ValidPassword!2026"},
            headers={settings.CSRF_HEADER_NAME: valid_csrf, "Origin": "http://localhost:5173"},
        )
        assert r_ok.status_code == 200

    def test_csrf_signature_helper_validates_expiry(self):
        old_ts = int(time.time()) - settings.CSRF_TOKEN_EXPIRE_SECONDS - 10
        expired_csrf = generate_csrf_token(now_ts=old_ts)
        assert verify_csrf_token_signature(expired_csrf) is False


# ===========================================================================
# CLINICAL AUTHORIZATION PRESERVATION REGRESSION
# ===========================================================================

class TestClinicalAuthorizationPreserved:
    """Confirm Batch 3 auth preserves FamilyMember + PatientProfileAccess ACL isolation."""

    def test_authenticated_verified_user_cannot_bypass_profile_acl(
        self, auth_client: TestClient, db_session: Session
    ):
        owner = _create_verified_user(db_session, email="acl_owner@example.com", password="ValidPassword!2026")
        other = _create_verified_user(db_session, email="acl_other@example.com", password="ValidPassword!2026")

        family = Family(name="ACL Family", created_by_user_id=owner.id)
        db_session.add(family)
        db_session.flush()
        db_session.add(FamilyMember(family_id=family.id, user_id=owner.id, role=FamilyRole.OWNER))
        profile = PatientProfile(
            family_id=family.id,
            linked_user_id=other.id,
            created_by_user_id=owner.id,
            first_name="Protected",
            last_name="Patient",
        )
        db_session.add(profile)
        db_session.flush()
        db_session.add(
            PatientProfileAccess(
                family_id=family.id,
                profile_id=profile.id,
                user_id=owner.id,
                access_level=ProfileAccessLevel.MANAGING_GUARDIAN,
                granted_by_user_id=owner.id,
            )
        )
        db_session.commit()

        # Login succeeds for `other`, yet clinical ACL still blocks `other`
        r_login, _ = _login_with_csrf(auth_client, "acl_other@example.com", "ValidPassword!2026")
        assert r_login.status_code == 200

        with pytest.raises(ClinicalAuthorizationError):
            require_patient_profile_access(db_session, other, profile.id, {ProfileAccessLevel.VIEWER})

        grant = require_patient_profile_access(db_session, owner, profile.id, {ProfileAccessLevel.VIEWER, ProfileAccessLevel.MANAGING_GUARDIAN})
        assert grant.access_level == ProfileAccessLevel.MANAGING_GUARDIAN
