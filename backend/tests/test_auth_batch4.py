"""Comprehensive tests for MediVault Authentication Batch 4:
Logout, Logout-All, Session Listing, and Individual Session Revocation.
"""
from datetime import datetime, timedelta, timezone
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.jwt import decode_access_token
from app.core.security import hash_password, hash_token
from app.main import app as fastapi_app
from app.models import (
    AccountStatus,
    AuditLog,
    AuditOutcome,
    RefreshToken,
    User,
    UserSession,
)
from app.services.auth_service import (
    list_active_sessions,
    logout_all_sessions,
    logout_current_session,
)


def _create_user(
    db: Session,
    email: str = "user@example.com",
    password: str = "StrongPassw0rd!2026",
    display_name: str = "Batch4 User",
) -> User:
    user = User(
        email=email.strip().lower(),
        hashed_password=hash_password(password),
        full_name=display_name,
        display_name=display_name,
        status=AccountStatus.ACTIVE,
        email_verified_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _login_device(
    client: TestClient,
    email: str,
    password: str = "StrongPassw0rd!2026",
    user_agent: str = "MediVault-Test-Browser/1.0",
) -> tuple[str, uuid.UUID, str, str]:
    """Bootstrap CSRF, sign in, and return (csrf_token, session_id, access_jwt, refresh_token)."""
    csrf_resp = client.get("/api/v1/auth/csrf")
    assert csrf_resp.status_code == 200
    csrf_token = csrf_resp.json()["csrf_token"]

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
        headers={
            settings.CSRF_HEADER_NAME: csrf_token,
            "Origin": "http://localhost:5173",
            "User-Agent": user_agent,
        },
    )
    assert login_resp.status_code == 200

    access_jwt = client.cookies.get(settings.ACCESS_COOKIE_NAME, path=settings.ACCESS_COOKIE_PATH)
    refresh_tok = client.cookies.get(settings.REFRESH_COOKIE_NAME, path=settings.REFRESH_COOKIE_PATH)
    assert access_jwt is not None and refresh_tok is not None
    session_id = decode_access_token(access_jwt).session_id
    return csrf_token, session_id, access_jwt, refresh_tok


def _csrf_headers(csrf_token: str) -> dict[str, str]:
    return {
        settings.CSRF_HEADER_NAME: csrf_token,
        "Origin": "http://localhost:5173",
    }


# ===========================================================================
# LOGOUT CURRENT DEVICE TESTS
# ===========================================================================

class TestLogoutEndpoint:
    """Tests for POST /api/v1/auth/logout."""

    def test_successful_logout_revokes_session_tokens_clears_cookies_and_logs_audit(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="logout@example.com")
        csrf, sid1, access_jwt, refresh_tok = _login_device(auth_client, "logout@example.com", user_agent="Device-1")

        # Sign in on a second device to prove logout only affects current session
        with TestClient(fastapi_app) as device2:
            csrf2, sid2, _, _ = _login_device(device2, "logout@example.com", user_agent="Device-2")

            resp = auth_client.post("/api/v1/auth/logout", headers=_csrf_headers(csrf))
            assert resp.status_code == 200
            assert resp.json()["message"]

            # Access, refresh, and CSRF cookies must all be cleared
            set_cookies = resp.headers.get_list("set-cookie")
            cleared_names = {h.split("=", 1)[0] for h in set_cookies if "Max-Age=0" in h or '=""' in h}
            assert settings.ACCESS_COOKIE_NAME in cleared_names
            assert settings.REFRESH_COOKIE_NAME in cleared_names
            assert settings.CSRF_COOKIE_NAME in cleared_names

            # Session and refresh token revoked in DB
            db_session.expire_all()
            s1 = db_session.scalar(select(UserSession).where(UserSession.id == sid1))
            assert s1.revoked_at is not None
            assert s1.revoke_reason == "user_logout"

            rt1 = db_session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(refresh_tok)))
            assert rt1.revoked_at is not None

            # Audit log recorded
            audit = db_session.scalar(
                select(AuditLog).where(
                    AuditLog.user_id == user.id,
                    AuditLog.action == "auth.logout",
                    AuditLog.resource_id == sid1,
                )
            )
            assert audit is not None
            assert audit.outcome == AuditOutcome.SUCCESS

            # Previously issued access token and refresh token must be immediately unusable
            auth_client.cookies.set(settings.ACCESS_COOKIE_NAME, access_jwt, path=settings.ACCESS_COOKIE_PATH)
            auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, refresh_tok, path=settings.REFRESH_COOKIE_PATH)
            auth_client.cookies.set(settings.CSRF_COOKIE_NAME, csrf, path=settings.CSRF_COOKIE_PATH)

            assert auth_client.get("/api/v1/auth/sessions").status_code == 401
            assert auth_client.post("/api/v1/auth/refresh", headers=_csrf_headers(csrf)).status_code == 401

            # Device 2 remains completely unaffected
            r_dev2 = device2.get("/api/v1/auth/sessions")
            assert r_dev2.status_code == 200
            assert [s["session_id"] for s in r_dev2.json()["sessions"]] == [str(sid2)]

    def test_repeated_logout_is_safe_and_idempotent(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="repeat_logout@example.com")
        csrf, sid1, access_jwt, _ = _login_device(auth_client, "repeat_logout@example.com")

        with TestClient(fastapi_app) as device2:
            _, sid2, _, _ = _login_device(device2, "repeat_logout@example.com")

            assert auth_client.post("/api/v1/auth/logout", headers=_csrf_headers(csrf)).status_code == 200
            db_session.expire_all()
            first_revoked_at = db_session.scalar(select(UserSession.revoked_at).where(UserSession.id == sid1))

            # Service-level idempotency check (simulates concurrent double-logout)
            logout_current_session(db_session, user_id=user.id, session_id=sid1, client_ip="127.0.0.1", user_agent="t")
            db_session.expire_all()
            assert db_session.scalar(select(UserSession.revoked_at).where(UserSession.id == sid1)) == first_revoked_at

            # HTTP repeat with stale cookies is safely rejected and does not reactivate or touch device2
            auth_client.cookies.set(settings.ACCESS_COOKIE_NAME, access_jwt, path=settings.ACCESS_COOKIE_PATH)
            auth_client.cookies.set(settings.CSRF_COOKIE_NAME, csrf, path=settings.CSRF_COOKIE_PATH)
            assert auth_client.post("/api/v1/auth/logout", headers=_csrf_headers(csrf)).status_code == 401
            assert device2.get("/api/v1/auth/sessions").status_code == 200

    def test_logout_rejects_missing_auth_and_invalid_csrf(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_user(db_session, email="csrf_logout@example.com")
        csrf_unauth = auth_client.get("/api/v1/auth/csrf").json()["csrf_token"]

        # Missing authentication
        assert auth_client.post("/api/v1/auth/logout", headers=_csrf_headers(csrf_unauth)).status_code == 401

        # Authenticated but missing/invalid CSRF
        _login_device(auth_client, "csrf_logout@example.com")
        assert auth_client.post("/api/v1/auth/logout").status_code == 403
        assert auth_client.post(
            "/api/v1/auth/logout",
            headers={settings.CSRF_HEADER_NAME: "wrong", "Origin": "http://localhost:5173"},
        ).status_code == 403


# ===========================================================================
# LOGOUT ALL DEVICES TESTS
# ===========================================================================

class TestLogoutAllEndpoint:
    """Tests for POST /api/v1/auth/logout-all."""

    def test_logout_all_revokes_all_user_sessions_only_and_clears_cookies(
        self, auth_client: TestClient, db_session: Session
    ):
        alice = _create_user(db_session, email="alice_all@example.com")
        bob = _create_user(db_session, email="bob_all@example.com")

        csrf_a1, sid_a1, jwt_a1, ref_a1 = _login_device(auth_client, "alice_all@example.com", user_agent="Alice-1")

        with TestClient(fastapi_app) as alice_dev2, TestClient(fastapi_app) as bob_dev:
            _, sid_a2, jwt_a2, ref_a2 = _login_device(alice_dev2, "alice_all@example.com", user_agent="Alice-2")
            _, sid_b, _, _ = _login_device(bob_dev, "bob_all@example.com", user_agent="Bob-1")

            resp = auth_client.post("/api/v1/auth/logout-all", headers=_csrf_headers(csrf_a1))
            assert resp.status_code == 200

            set_cookies = resp.headers.get_list("set-cookie")
            cleared_names = {h.split("=", 1)[0] for h in set_cookies if "Max-Age=0" in h or '=""' in h}
            assert settings.ACCESS_COOKIE_NAME in cleared_names
            assert settings.REFRESH_COOKIE_NAME in cleared_names
            assert settings.CSRF_COOKIE_NAME in cleared_names

            db_session.expire_all()
            alice_sessions = db_session.scalars(select(UserSession).where(UserSession.user_id == alice.id)).all()
            assert len(alice_sessions) == 2
            assert all(s.revoked_at is not None and s.revoke_reason == "user_logout_all" for s in alice_sessions)

            alice_tokens = db_session.scalars(
                select(RefreshToken).where(RefreshToken.session_id.in_([sid_a1, sid_a2]))
            ).all()
            assert all(t.revoked_at is not None for t in alice_tokens)

            # Audit recorded
            audit = db_session.scalar(
                select(AuditLog).where(
                    AuditLog.user_id == alice.id,
                    AuditLog.action == "auth.logout_all",
                )
            )
            assert audit is not None
            assert audit.details["revoked_session_count"] == 2

            # All of Alice's previously issued JWTs and refresh tokens fail immediately
            assert alice_dev2.get("/api/v1/auth/sessions").status_code == 401
            auth_client.cookies.set(settings.ACCESS_COOKIE_NAME, jwt_a1, path=settings.ACCESS_COOKIE_PATH)
            assert auth_client.get("/api/v1/auth/sessions").status_code == 401

            # Bob's session remains completely untouched
            bob_list = bob_dev.get("/api/v1/auth/sessions")
            assert bob_list.status_code == 200
            assert [s["session_id"] for s in bob_list.json()["sessions"]] == [str(sid_b)]

            # Repeated service-level call is safe (0 active sessions)
            revoked_again = logout_all_sessions(
                db_session, user_id=alice.id, client_ip="127.0.0.1", user_agent="t"
            )
            assert revoked_again == 0

            # Repeated HTTP call with stale cookies rejected cleanly
            auth_client.cookies.set(settings.ACCESS_COOKIE_NAME, jwt_a2, path=settings.ACCESS_COOKIE_PATH)
            auth_client.cookies.set(settings.CSRF_COOKIE_NAME, csrf_a1, path=settings.CSRF_COOKIE_PATH)
            assert auth_client.post("/api/v1/auth/logout-all", headers=_csrf_headers(csrf_a1)).status_code == 401

    def test_logout_all_rejects_missing_auth_and_invalid_csrf(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_user(db_session, email="all_guard@example.com")
        csrf_unauth = auth_client.get("/api/v1/auth/csrf").json()["csrf_token"]
        assert auth_client.post("/api/v1/auth/logout-all", headers=_csrf_headers(csrf_unauth)).status_code == 401

        _login_device(auth_client, "all_guard@example.com")
        assert auth_client.post("/api/v1/auth/logout-all").status_code == 403


# ===========================================================================
# SESSION LISTING TESTS
# ===========================================================================

class TestListSessionsEndpoint:
    """Tests for GET /api/v1/auth/sessions."""

    def test_list_sessions_filters_user_active_only_marks_current_and_hides_secrets(
        self, auth_client: TestClient, db_session: Session
    ):
        alice = _create_user(db_session, email="list_alice@example.com")
        bob = _create_user(db_session, email="list_bob@example.com")

        _, sid_a1, _, _ = _login_device(auth_client, "list_alice@example.com", user_agent="Laptop Chrome")

        with TestClient(fastapi_app) as alice_dev2, TestClient(fastapi_app) as bob_dev:
            _, sid_a2, _, _ = _login_device(alice_dev2, "list_alice@example.com", user_agent="Phone Safari")
            _login_device(bob_dev, "list_bob@example.com", user_agent="Bob Browser")

            # Seed an expired and a revoked session for Alice — both must be excluded
            now = datetime.now(timezone.utc)
            db_session.add_all([
                UserSession(
                    user_id=alice.id,
                    created_at=now - timedelta(days=31),
                    last_used_at=now - timedelta(days=1),
                    expires_at=now - timedelta(minutes=5),
                    user_agent="Expired-Browser",
                ),
                UserSession(
                    user_id=alice.id,
                    created_at=now - timedelta(days=2),
                    last_used_at=now - timedelta(days=1),
                    expires_at=now + timedelta(days=28),
                    revoked_at=now - timedelta(hours=1),
                    revoke_reason="old_logout",
                    user_agent="Revoked-Browser",
                ),
            ])
            db_session.commit()

            resp = auth_client.get("/api/v1/auth/sessions")
            assert resp.status_code == 200
            data = resp.json()
            sessions = data["sessions"]

            assert len(sessions) == 2
            by_id = {s["session_id"]: s for s in sessions}
            assert set(by_id.keys()) == {str(sid_a1), str(sid_a2)}

            assert by_id[str(sid_a1)]["is_current"] is True
            assert by_id[str(sid_a1)]["user_agent"] == "Laptop Chrome"
            assert by_id[str(sid_a2)]["is_current"] is False
            assert by_id[str(sid_a2)]["user_agent"] == "Phone Safari"

            # Verify no sensitive fields exposed
            expected_keys = {"session_id", "created_at", "last_used_at", "expires_at", "is_current", "user_agent"}
            for item in sessions:
                assert set(item.keys()) == expected_keys
                assert "ip_address" not in item
                assert "token_hash" not in item
                assert "refresh_token" not in item
                assert "hashed_password" not in item

    def test_empty_sessions_service_and_unauthenticated_rejection(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="empty_sess@example.com")
        assert list_active_sessions(db_session, user_id=user.id) == []
        assert auth_client.get("/api/v1/auth/sessions").status_code == 401


# ===========================================================================
# INDIVIDUAL SESSION REVOCATION TESTS
# ===========================================================================

class TestRevokeSessionEndpoint:
    """Tests for DELETE /api/v1/auth/sessions/{session_id}."""

    def test_revoke_other_own_session_keeps_current_active(
        self, auth_client: TestClient, db_session: Session
    ):
        user = _create_user(db_session, email="rev_other@example.com")
        csrf1, sid1, _, _ = _login_device(auth_client, "rev_other@example.com", user_agent="Current")

        with TestClient(fastapi_app) as dev2:
            csrf2, sid2, jwt2, ref2 = _login_device(dev2, "rev_other@example.com", user_agent="Other")

            r_del = auth_client.delete(
                f"/api/v1/auth/sessions/{sid2}",
                headers=_csrf_headers(csrf1),
            )
            assert r_del.status_code == 200

            # Current session cookies must NOT be cleared when revoking a different session
            assert settings.ACCESS_COOKIE_NAME not in r_del.headers.get_list("set-cookie")
            assert auth_client.get("/api/v1/auth/sessions").status_code == 200

            # Revoked session's access JWT and refresh token fail immediately
            assert dev2.get("/api/v1/auth/sessions").status_code == 401
            assert dev2.post("/api/v1/auth/refresh", headers=_csrf_headers(csrf2)).status_code == 401

            db_session.expire_all()
            s2 = db_session.scalar(select(UserSession).where(UserSession.id == sid2))
            first_revoked_at = s2.revoked_at
            assert first_revoked_at is not None
            assert s2.revoke_reason == "user_session_revoked"
            rt2 = db_session.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(ref2)))
            assert rt2.revoked_at is not None

            # Audit log recorded
            audit = db_session.scalar(
                select(AuditLog).where(
                    AuditLog.user_id == user.id,
                    AuditLog.action == "auth.session_revoked",
                    AuditLog.resource_id == sid2,
                )
            )
            assert audit is not None

            # Repeated revocation from active session succeeds safely without altering revoked_at
            r_repeat = auth_client.delete(
                f"/api/v1/auth/sessions/{sid2}",
                headers=_csrf_headers(csrf1),
            )
            assert r_repeat.status_code == 200
            db_session.expire_all()
            assert db_session.scalar(select(UserSession.revoked_at).where(UserSession.id == sid2)) == first_revoked_at

    def test_revoke_current_session_clears_cookies_and_invalidates_jwt(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_user(db_session, email="rev_self@example.com")
        csrf, sid, jwt_tok, ref_tok = _login_device(auth_client, "rev_self@example.com")

        resp = auth_client.delete(
            f"/api/v1/auth/sessions/{sid}",
            headers=_csrf_headers(csrf),
        )
        assert resp.status_code == 200

        set_cookies = resp.headers.get_list("set-cookie")
        cleared_names = {h.split("=", 1)[0] for h in set_cookies if "Max-Age=0" in h or '=""' in h}
        assert settings.ACCESS_COOKIE_NAME in cleared_names
        assert settings.REFRESH_COOKIE_NAME in cleared_names
        assert settings.CSRF_COOKIE_NAME in cleared_names

        auth_client.cookies.set(settings.ACCESS_COOKIE_NAME, jwt_tok, path=settings.ACCESS_COOKIE_PATH)
        assert auth_client.get("/api/v1/auth/sessions").status_code == 401
        auth_client.cookies.set(settings.REFRESH_COOKIE_NAME, ref_tok, path=settings.REFRESH_COOKIE_PATH)
        auth_client.cookies.set(settings.CSRF_COOKIE_NAME, csrf, path=settings.CSRF_COOKIE_PATH)
        assert auth_client.post("/api/v1/auth/refresh", headers=_csrf_headers(csrf)).status_code == 401

    def test_cannot_revoke_another_users_session_or_nonexistent_and_requires_csrf(
        self, auth_client: TestClient, db_session: Session
    ):
        _create_user(db_session, email="alice_own@example.com")
        _create_user(db_session, email="bob_own@example.com")

        csrf_alice, _ , _, _ = _login_device(auth_client, "alice_own@example.com")
        with TestClient(fastapi_app) as bob_client:
            _, sid_bob, _, _ = _login_device(bob_client, "bob_own@example.com")

            # Missing CSRF -> 403
            assert auth_client.delete(f"/api/v1/auth/sessions/{sid_bob}").status_code == 403

            # Cross-user session revocation -> 404 (no existence disclosure)
            r_cross = auth_client.delete(
                f"/api/v1/auth/sessions/{sid_bob}",
                headers=_csrf_headers(csrf_alice),
            )
            r_missing = auth_client.delete(
                f"/api/v1/auth/sessions/{uuid.uuid4()}",
                headers=_csrf_headers(csrf_alice),
            )
            assert r_cross.status_code == 404
            assert r_missing.status_code == 404
            assert r_cross.json() == r_missing.json()

            # Bob's session must remain active
            assert bob_client.get("/api/v1/auth/sessions").status_code == 200

