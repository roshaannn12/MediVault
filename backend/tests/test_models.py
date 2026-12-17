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
)


def test_models_metadata_registration():
    """Verify all ten models are registered in Base.metadata."""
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


def test_family_members_unique_constraint():
    """Verify family_members has exactly one unique constraint on (family_id, user_id)."""
    table = Base.metadata.tables["family_members"]
    unique_constraints = [
        c for c in table.constraints if type(c).__name__ == "UniqueConstraint"
    ]
    assert len(unique_constraints) == 1
    assert unique_constraints[0].name == "uq_family_members_family_user"
    col_names = [col.name for col in unique_constraints[0].columns]
    assert col_names == ["family_id", "user_id"]


def test_patient_profile_access_composite_foreign_keys():
    """Verify composite foreign keys on patient_profile_access."""
    table = Base.metadata.tables["patient_profile_access"]
    fk_constraints = {
        c.name: c
        for c in table.constraints
        if type(c).__name__ == "ForeignKeyConstraint"
    }

    assert "fk_profile_access_profile_family" in fk_constraints
    assert "fk_profile_access_member_family" in fk_constraints

    fk_profile = fk_constraints["fk_profile_access_profile_family"]
    assert [col.name for col in fk_profile.columns] == ["profile_id", "family_id"]
    assert fk_profile.ondelete == "CASCADE"

    fk_member = fk_constraints["fk_profile_access_member_family"]
    assert [col.name for col in fk_member.columns] == ["family_id", "user_id"]
    assert fk_member.ondelete == "CASCADE"


def test_patient_profile_biological_sex_optional():
    """Verify biological_sex is genuinely nullable and defaults to None."""
    col = Base.metadata.tables["patient_profiles"].columns["biological_sex"]
    assert col.nullable is True
    assert col.default is None


def test_medical_documents_constraints():
    """Verify medical_documents check constraints and scoped storage path uniqueness."""
    table = Base.metadata.tables["medical_documents"]
    check_names = {c.name for c in table.constraints if type(c).__name__ == "CheckConstraint"}
    assert "chk_doc_file_size_positive" in check_names
    assert "chk_doc_sha256_hex" in check_names
    assert "chk_doc_processing_after_upload" in check_names

    unique_names = {c.name for c in table.constraints if type(c).__name__ == "UniqueConstraint"}
    assert "uq_documents_provider_path" in unique_names


def test_audit_logs_nullable_ip_and_no_foreign_keys():
    """Verify audit_logs has nullable ip_address and standalone historical UUIDs without foreign keys."""
    table = Base.metadata.tables["audit_logs"]
    assert table.columns["ip_address"].nullable is True

    # Audit records must have NO foreign keys to users, families, or patient_profiles
    # so entity deletions never cascade, mutate, or get blocked by audit entries.
    assert len(table.foreign_keys) == 0
    assert "user_id" in table.columns
    assert "family_id" in table.columns
    assert "patient_profile_id" in table.columns


def test_primary_keys_server_default():
    """Verify all primary keys have gen_random_uuid() server_default and uuid.uuid4 default."""
    for table_name in [
        "users",
        "families",
        "family_members",
        "patient_profiles",
        "patient_profile_access",
        "medical_documents",
        "audit_logs",
    ]:
        table = Base.metadata.tables[table_name]
        pk_col = table.columns["id"]
        assert pk_col.primary_key is True
        assert pk_col.server_default is not None
        assert "gen_random_uuid()" in str(pk_col.server_default.arg)
        assert pk_col.default is not None


def test_orm_mappers_compile():
    """Verify all ORM relationships and mappers configure cleanly."""
    configure_mappers()


def test_migration_script_integrity():
    """Verify that 0002_create_core_entities.py exists and correctly chains to 0001_pgvector."""
    from pathlib import Path
    migration_file = Path(__file__).resolve().parent.parent / "alembic" / "versions" / "0002_create_core_entities.py"
    assert migration_file.exists()
    content = migration_file.read_text(encoding="utf-8")
    assert "revision: str = '0002_core_entities'" in content
    assert "down_revision: Union[str, Sequence[str], None] = '0001_pgvector'" in content
    assert "def upgrade()" in content
    assert "def downgrade()" in content

