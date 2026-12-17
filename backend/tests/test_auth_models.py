"""Tests for authentication-related models: UserSession, RefreshToken, AuthToken.

Also includes regression tests for the existing User model display_name addition
and verifies that existing models remain unmodified.
"""
import uuid
from datetime import datetime, timezone, timedelta

import pytest
from sqlalchemy.orm import configure_mappers

from app.core.database import Base
from app.models import (
    User,
    Family,
    FamilyMember,
    PatientProfile,
    PatientProfileAccess,
    MedicalDocument,
    AuditLog,
    UserSession,
    RefreshToken,
    AuthToken,
    AccountStatus,
    FamilyRole,
    BiologicalSex,
    ProfileAccessLevel,
    StorageProvider,
    UploadStatus,
    ProcessingStatus,
    DocumentCategory,
    AuditActorType,
    AuditOutcome,
    AuthTokenPurpose,
)


# ===========================================================================
# METADATA REGISTRATION
# ===========================================================================

class TestMetadataRegistration:
    """Verify all ten models are registered in Base.metadata."""

    def test_all_tables_registered(self):
        expected_tables = {
            "users",
            "families",
            "family_members",
            "patient_profiles",
            "patient_profile_access",
            "medical_documents",
            "audit_logs",
            "user_sessions",
            "refresh_tokens",
            "auth_tokens",
        }
        registered_tables = set(Base.metadata.tables.keys())
        assert expected_tables == registered_tables

    def test_orm_mappers_compile(self):
        """Verify all ORM relationships and mappers configure cleanly."""
        configure_mappers()


# ===========================================================================
# USER MODEL — display_name ADDITION
# ===========================================================================

class TestUserDisplayName:
    """Verify display_name was added to User without breaking existing columns."""

    def test_display_name_column_exists(self):
        col = Base.metadata.tables["users"].columns["display_name"]
        assert col is not None

    def test_display_name_not_nullable(self):
        col = Base.metadata.tables["users"].columns["display_name"]
        assert col.nullable is False

    def test_display_name_max_length(self):
        col = Base.metadata.tables["users"].columns["display_name"]
        assert col.type.length == 100

    def test_existing_columns_preserved(self):
        """All original user columns must still exist."""
        expected_cols = {
            "id", "email", "hashed_password", "full_name", "display_name",
            "phone_number", "status", "email_verified_at", "deactivated_at",
            "deleted_at", "created_at", "updated_at",
        }
        actual_cols = set(Base.metadata.tables["users"].columns.keys())
        assert expected_cols == actual_cols

    def test_email_uniqueness_index_preserved(self):
        table = Base.metadata.tables["users"]
        idx_names = {idx.name for idx in table.indexes}
        assert "uq_users_email_lower" in idx_names

    def test_user_instantiation_with_display_name(self):
        user = User(
            email="test@example.com",
            hashed_password="hashed",
            full_name="Test User",
            display_name="Testy",
        )
        assert user.display_name == "Testy"
        assert user.full_name == "Test User"


# ===========================================================================
# USER_SESSIONS MODEL
# ===========================================================================

class TestUserSessionModel:
    """Verify UserSession table structure, constraints, and relationships."""

    def test_table_exists(self):
        assert "user_sessions" in Base.metadata.tables

    def test_primary_key(self):
        pk = Base.metadata.tables["user_sessions"].columns["id"]
        assert pk.primary_key is True
        assert "gen_random_uuid()" in str(pk.server_default.arg)
        assert pk.default is not None

    def test_user_id_foreign_key(self):
        col = Base.metadata.tables["user_sessions"].columns["user_id"]
        assert col.nullable is False
        fks = list(col.foreign_keys)
        assert len(fks) == 1
        assert str(fks[0].target_fullname) == "users.id"

    def test_cascade_delete_from_user(self):
        col = Base.metadata.tables["user_sessions"].columns["user_id"]
        fk = list(col.foreign_keys)[0]
        assert fk.ondelete == "CASCADE"

    def test_expires_after_created_check(self):
        table = Base.metadata.tables["user_sessions"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_session_expires_after_created" in check_names

    def test_revoke_consistency_check(self):
        table = Base.metadata.tables["user_sessions"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_session_revoke_consistency" in check_names

    def test_ip_address_is_inet_type(self):
        col = Base.metadata.tables["user_sessions"].columns["ip_address"]
        assert col.nullable is True
        assert "INET" in str(col.type).upper()

    def test_user_agent_is_text(self):
        col = Base.metadata.tables["user_sessions"].columns["user_agent"]
        assert col.nullable is True

    def test_indexes(self):
        table = Base.metadata.tables["user_sessions"]
        idx_names = {idx.name for idx in table.indexes}
        assert "idx_user_sessions_user" in idx_names
        assert "idx_user_sessions_expires" in idx_names

    def test_expires_index_is_partial(self):
        table = Base.metadata.tables["user_sessions"]
        expires_idx = next(i for i in table.indexes if i.name == "idx_user_sessions_expires")
        # Partial index should have a WHERE clause (revoked_at IS NULL)
        assert expires_idx.dialect_options.get("postgresql", {}).get("where") is not None

    def test_revoked_at_nullable(self):
        col = Base.metadata.tables["user_sessions"].columns["revoked_at"]
        assert col.nullable is True

    def test_revoke_reason_nullable(self):
        col = Base.metadata.tables["user_sessions"].columns["revoke_reason"]
        assert col.nullable is True

    def test_last_used_at_server_default(self):
        col = Base.metadata.tables["user_sessions"].columns["last_used_at"]
        assert col.server_default is not None
        assert "now()" in str(col.server_default.arg)

    def test_session_instantiation(self):
        now = datetime.now(timezone.utc)
        session = UserSession(
            user_id=uuid.uuid4(),
            expires_at=now + timedelta(days=30),
        )
        assert session.user_id is not None
        assert session.expires_at > now
        assert session.revoked_at is None
        assert session.revoke_reason is None

    def test_user_sessions_relationship(self):
        """Verify User.sessions relationship exists."""
        user = User(
            email="a@b.com",
            hashed_password="x",
            full_name="A B",
            display_name="AB",
        )
        assert hasattr(user, "sessions")
        assert isinstance(user.sessions, list)


# ===========================================================================
# REFRESH_TOKENS MODEL
# ===========================================================================

class TestRefreshTokenModel:
    """Verify RefreshToken table structure, constraints, and relationships."""

    def test_table_exists(self):
        assert "refresh_tokens" in Base.metadata.tables

    def test_primary_key(self):
        pk = Base.metadata.tables["refresh_tokens"].columns["id"]
        assert pk.primary_key is True
        assert "gen_random_uuid()" in str(pk.server_default.arg)
        assert pk.default is not None

    def test_session_id_foreign_key(self):
        col = Base.metadata.tables["refresh_tokens"].columns["session_id"]
        assert col.nullable is False
        targets = {str(fk.target_fullname) for fk in col.foreign_keys}
        assert targets == {"user_sessions.id", "refresh_tokens.session_id"}

    def test_session_cascade_delete(self):
        col = Base.metadata.tables["refresh_tokens"].columns["session_id"]
        session_fk = next(fk for fk in col.foreign_keys if str(fk.target_fullname) == "user_sessions.id")
        assert session_fk.ondelete == "CASCADE"

    def test_token_hash_is_bytea_unique(self):
        col = Base.metadata.tables["refresh_tokens"].columns["token_hash"]
        assert col.nullable is False
        assert col.unique is True

    def test_replaced_by_self_referencing_fk(self):
        table = Base.metadata.tables["refresh_tokens"]
        fk_constraints = {
            c.name: c
            for c in table.constraints
            if type(c).__name__ == "ForeignKeyConstraint"
        }
        assert "fk_rt_replaced_by_same_session" in fk_constraints
        fk = fk_constraints["fk_rt_replaced_by_same_session"]
        assert [c.name for c in fk.columns] == ["replaced_by_token_id", "session_id"]
        assert [el.target_fullname for el in fk.elements] == [
            "refresh_tokens.id",
            "refresh_tokens.session_id",
        ]
        assert fk.ondelete == "NO ACTION"
        assert fk.deferrable is True
        assert fk.initially == "DEFERRED"

    def test_replaced_by_unique_and_session_composite_unique(self):
        table = Base.metadata.tables["refresh_tokens"]
        unique_constraints = {
            c.name: c
            for c in table.constraints
            if type(c).__name__ == "UniqueConstraint"
        }
        assert "uq_refresh_tokens_id_session" in unique_constraints
        assert [c.name for c in unique_constraints["uq_refresh_tokens_id_session"].columns] == [
            "id", "session_id"
        ]
        assert "uq_refresh_tokens_replaced_by" in unique_constraints
        assert [c.name for c in unique_constraints["uq_refresh_tokens_replaced_by"].columns] == [
            "replaced_by_token_id"
        ]

    def test_no_self_replacement_check(self):
        table = Base.metadata.tables["refresh_tokens"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_rt_no_self_replacement" in check_names

    def test_expires_after_issued_check(self):
        table = Base.metadata.tables["refresh_tokens"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_rt_expires_after_issued" in check_names

    def test_not_consumed_and_revoked_check(self):
        table = Base.metadata.tables["refresh_tokens"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_rt_not_consumed_and_revoked" in check_names

    def test_consumed_has_successor_check(self):
        table = Base.metadata.tables["refresh_tokens"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_rt_consumed_has_successor" in check_names

    def test_indexes(self):
        table = Base.metadata.tables["refresh_tokens"]
        idx_names = {idx.name for idx in table.indexes}
        assert "idx_refresh_tokens_session" in idx_names
        assert "idx_refresh_tokens_expires" in idx_names

    def test_expires_index_is_partial(self):
        table = Base.metadata.tables["refresh_tokens"]
        expires_idx = next(i for i in table.indexes if i.name == "idx_refresh_tokens_expires")
        assert expires_idx.dialect_options.get("postgresql", {}).get("where") is not None

    def test_refresh_token_instantiation(self):
        now = datetime.now(timezone.utc)
        rt = RefreshToken(
            session_id=uuid.uuid4(),
            token_hash=b"\x00" * 32,
            expires_at=now + timedelta(days=30),
        )
        assert rt.session_id is not None
        assert rt.token_hash == b"\x00" * 32
        assert rt.consumed_at is None
        assert rt.revoked_at is None
        assert rt.replaced_by_token_id is None

    def test_session_refresh_tokens_relationship(self):
        """Verify UserSession.refresh_tokens relationship exists."""
        sess = UserSession(
            user_id=uuid.uuid4(),
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        assert hasattr(sess, "refresh_tokens")
        assert isinstance(sess.refresh_tokens, list)

    def test_successor_relationship_exists(self):
        """Verify RefreshToken.successor relationship is defined."""
        rt = RefreshToken(
            session_id=uuid.uuid4(),
            token_hash=b"\x01" * 32,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        assert hasattr(rt, "successor")


# ===========================================================================
# AUTH_TOKENS MODEL
# ===========================================================================

class TestAuthTokenModel:
    """Verify AuthToken table structure, constraints, and relationships."""

    def test_table_exists(self):
        assert "auth_tokens" in Base.metadata.tables

    def test_primary_key(self):
        pk = Base.metadata.tables["auth_tokens"].columns["id"]
        assert pk.primary_key is True
        assert "gen_random_uuid()" in str(pk.server_default.arg)
        assert pk.default is not None

    def test_user_id_foreign_key(self):
        col = Base.metadata.tables["auth_tokens"].columns["user_id"]
        assert col.nullable is False
        fks = list(col.foreign_keys)
        assert len(fks) == 1
        assert str(fks[0].target_fullname) == "users.id"

    def test_user_cascade_delete(self):
        col = Base.metadata.tables["auth_tokens"].columns["user_id"]
        fk = list(col.foreign_keys)[0]
        assert fk.ondelete == "CASCADE"

    def test_token_hash_is_bytea_unique(self):
        col = Base.metadata.tables["auth_tokens"].columns["token_hash"]
        assert col.nullable is False
        assert col.unique is True

    def test_purpose_enum_values(self):
        assert AuthTokenPurpose.EMAIL_VERIFICATION.value == "EMAIL_VERIFICATION"
        assert AuthTokenPurpose.PASSWORD_RESET.value == "PASSWORD_RESET"
        assert len(AuthTokenPurpose) == 2

    def test_purpose_target_email_check(self):
        table = Base.metadata.tables["auth_tokens"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_at_purpose_target_email" in check_names

    def test_not_consumed_and_revoked_check(self):
        table = Base.metadata.tables["auth_tokens"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_at_not_consumed_and_revoked" in check_names

    def test_expires_after_created_check(self):
        table = Base.metadata.tables["auth_tokens"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_at_expires_after_created" in check_names

    def test_target_email_nullable(self):
        col = Base.metadata.tables["auth_tokens"].columns["target_email"]
        assert col.nullable is True

    def test_indexes(self):
        table = Base.metadata.tables["auth_tokens"]
        idx_names = {idx.name for idx in table.indexes}
        assert "idx_auth_tokens_user" in idx_names
        assert "idx_auth_tokens_user_purpose_active" in idx_names
        assert "idx_auth_tokens_expires" in idx_names

    def test_user_purpose_active_index_is_partial(self):
        table = Base.metadata.tables["auth_tokens"]
        idx = next(i for i in table.indexes if i.name == "idx_auth_tokens_user_purpose_active")
        assert idx.dialect_options.get("postgresql", {}).get("where") is not None

    def test_email_verification_token_instantiation(self):
        now = datetime.now(timezone.utc)
        at = AuthToken(
            user_id=uuid.uuid4(),
            token_hash=b"\xab" * 32,
            purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
            target_email="test@example.com",
            expires_at=now + timedelta(hours=24),
        )
        assert at.purpose == AuthTokenPurpose.EMAIL_VERIFICATION
        assert at.target_email == "test@example.com"
        assert at.consumed_at is None
        assert at.revoked_at is None

    def test_password_reset_token_instantiation(self):
        now = datetime.now(timezone.utc)
        at = AuthToken(
            user_id=uuid.uuid4(),
            token_hash=b"\xcd" * 32,
            purpose=AuthTokenPurpose.PASSWORD_RESET,
            target_email=None,
            expires_at=now + timedelta(minutes=30),
        )
        assert at.purpose == AuthTokenPurpose.PASSWORD_RESET
        assert at.target_email is None

    def test_user_auth_tokens_relationship(self):
        """Verify User.auth_tokens relationship exists."""
        user = User(
            email="b@c.com",
            hashed_password="y",
            full_name="B C",
            display_name="BC",
        )
        assert hasattr(user, "auth_tokens")
        assert isinstance(user.auth_tokens, list)


# ===========================================================================
# RELATIONSHIP INTEGRITY
# ===========================================================================

class TestRelationshipIntegrity:
    """Verify the User -> Session -> RefreshToken and User -> AuthToken chains."""

    def test_user_has_sessions_relationship(self):
        user = User(
            email="rel@test.com",
            hashed_password="p",
            full_name="Rel Test",
            display_name="RT",
        )
        assert hasattr(user, "sessions")

    def test_session_has_refresh_tokens_relationship(self):
        sess = UserSession(
            user_id=uuid.uuid4(),
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        assert hasattr(sess, "refresh_tokens")

    def test_session_has_user_relationship(self):
        sess = UserSession(
            user_id=uuid.uuid4(),
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        assert hasattr(sess, "user")

    def test_refresh_token_has_session_relationship(self):
        rt = RefreshToken(
            session_id=uuid.uuid4(),
            token_hash=b"\x02" * 32,
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
        )
        assert hasattr(rt, "session")

    def test_auth_token_has_user_relationship(self):
        at = AuthToken(
            user_id=uuid.uuid4(),
            token_hash=b"\x03" * 32,
            purpose=AuthTokenPurpose.EMAIL_VERIFICATION,
            target_email="x@y.com",
            expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
        )
        assert hasattr(at, "user")


# ===========================================================================
# MIGRATION INTEGRITY
# ===========================================================================

class TestMigrationIntegrity:
    """Verify migration file structure."""

    def test_migration_file_exists(self):
        from pathlib import Path
        migration = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0003_add_auth_tables_and_display_name.py"
        assert migration.exists()

    def test_migration_chains_to_0002(self):
        from pathlib import Path
        migration = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0003_add_auth_tables_and_display_name.py"
        content = migration.read_text(encoding="utf-8")
        assert "down_revision: Union[str, Sequence[str], None] = '0002_core_entities'" in content
        assert "revision: str = '7c2e1397dabe'" in content
        assert "def upgrade()" in content
        assert "def downgrade()" in content

    def test_migration_has_safe_backfill(self):
        """Verify display_name migration uses safe nullable-then-backfill strategy handling >100 chars."""
        from pathlib import Path
        migration = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0003_add_auth_tables_and_display_name.py"
        content = migration.read_text(encoding="utf-8")
        # Must add as nullable first
        assert "nullable=True" in content
        # Must handle full_name longer than 100 chars cleanly without failing
        assert "char_length(btrim(full_name)) > 100" in content
        assert "left(btrim(full_name), 97)" in content
        # Must set NOT NULL after backfill
        assert "nullable=False" in content
        assert "chk_users_display_name_non_empty" in content

    def test_migration_has_enum_drop_in_downgrade(self):
        """Verify downgrade drops auth_token_purpose enum type."""
        from pathlib import Path
        migration = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0003_add_auth_tables_and_display_name.py"
        content = migration.read_text(encoding="utf-8")
        assert "auth_token_purpose_enum.drop" in content

    def test_existing_migration_0002_not_modified(self):
        """Verify 0002 migration file is unchanged."""
        from pathlib import Path
        migration = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0002_create_core_entities.py"
        content = migration.read_text(encoding="utf-8")
        assert "revision: str = '0002_core_entities'" in content
        assert "down_revision: Union[str, Sequence[str], None] = '0001_pgvector'" in content

    def test_existing_migration_0001_not_modified(self):
        """Verify 0001 pgvector migration is unchanged."""
        from pathlib import Path
        migration = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0001_enable_pgvector.py"
        content = migration.read_text(encoding="utf-8")
        assert 'revision: str = "0001_pgvector"' in content
        assert "CREATE EXTENSION IF NOT EXISTS vector" in content


# ===========================================================================
# EXISTING MODEL REGRESSION
# ===========================================================================

class TestExistingModelsRegression:
    """Ensure the original seven models are intact."""

    def test_original_seven_tables(self):
        expected = {
            "users", "families", "family_members",
            "patient_profiles", "patient_profile_access",
            "medical_documents", "audit_logs",
        }
        registered = set(Base.metadata.tables.keys())
        assert expected.issubset(registered)

    def test_family_members_unique_constraint(self):
        table = Base.metadata.tables["family_members"]
        unique_constraints = [
            c for c in table.constraints if type(c).__name__ == "UniqueConstraint"
        ]
        assert len(unique_constraints) == 1
        assert unique_constraints[0].name == "uq_family_members_family_user"

    def test_patient_profile_access_composite_fks(self):
        table = Base.metadata.tables["patient_profile_access"]
        fk_constraints = {
            c.name: c
            for c in table.constraints
            if type(c).__name__ == "ForeignKeyConstraint"
        }
        assert "fk_profile_access_profile_family" in fk_constraints
        assert "fk_profile_access_member_family" in fk_constraints

    def test_biological_sex_nullable(self):
        col = Base.metadata.tables["patient_profiles"].columns["biological_sex"]
        assert col.nullable is True

    def test_medical_documents_check_constraints(self):
        table = Base.metadata.tables["medical_documents"]
        check_names = {
            c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"
        }
        assert "chk_doc_file_size_positive" in check_names
        assert "chk_doc_sha256_hex" in check_names
        assert "chk_doc_processing_after_upload" in check_names

    def test_audit_logs_no_foreign_keys(self):
        table = Base.metadata.tables["audit_logs"]
        assert len(table.foreign_keys) == 0

    def test_all_primary_keys_have_server_defaults(self):
        for table_name in Base.metadata.tables:
            table = Base.metadata.tables[table_name]
            pk_col = table.columns["id"]
            assert pk_col.primary_key is True
            assert pk_col.server_default is not None
            assert "gen_random_uuid()" in str(pk_col.server_default.arg)
            assert pk_col.default is not None

