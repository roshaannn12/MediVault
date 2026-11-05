"""Create core entities for MediVault

Revision ID: 0002_core_entities
Revises: 0001_pgvector
Create Date: 2026-11-05 17:10:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '0002_core_entities'
down_revision: Union[str, Sequence[str], None] = '0001_pgvector'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Enum definitions with explicit names
account_status_enum = sa.Enum(
    'PENDING_VERIFICATION', 'ACTIVE', 'DEACTIVATED', 'SUSPENDED', 'LOCKED',
    name='account_status'
)
family_role_enum = sa.Enum(
    'OWNER', 'ADMIN', 'MEMBER',
    name='family_role'
)
biological_sex_enum = sa.Enum(
    'MALE', 'FEMALE', 'INTERSEX', 'UNSPECIFIED',
    name='biological_sex'
)
profile_access_level_enum = sa.Enum(
    'MANAGING_GUARDIAN', 'EDITOR', 'VIEWER',
    name='profile_access_level'
)
storage_provider_enum = sa.Enum(
    'LOCAL', 'S3', 'GCS', 'MINIO', 'AZURE_BLOB',
    name='storage_provider'
)
upload_status_enum = sa.Enum(
    'PENDING', 'COMPLETED', 'FAILED',
    name='upload_status'
)
processing_status_enum = sa.Enum(
    'UNPROCESSED', 'QUEUED', 'PROCESSING', 'EXTRACTED', 'FAILED',
    name='processing_status'
)
document_category_enum = sa.Enum(
    'LAB_REPORT', 'PRESCRIPTION', 'DISCHARGE_SUMMARY', 'IMAGING',
    'CONSULTATION_NOTE', 'INSURANCE_CLAIM', 'OTHER',
    name='document_category'
)
audit_actor_type_enum = sa.Enum(
    'USER', 'SYSTEM_WORKER', 'ADMIN_SUPPORT', 'EXTERNAL_SERVICE',
    name='audit_actor_type'
)
audit_outcome_enum = sa.Enum(
    'SUCCESS', 'FAILURE', 'DENIED',
    name='audit_outcome'
)


def upgrade() -> None:
    # -------------------------------------------------------------------------
    # 1. USERS TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'users',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('hashed_password', sa.String(length=255), nullable=False),
        sa.Column('full_name', sa.String(length=120), nullable=False),
        sa.Column('phone_number', sa.String(length=32), nullable=True),
        sa.Column('status', account_status_enum, nullable=False),
        sa.Column('email_verified_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deactivated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('uq_users_email_lower', 'users', [sa.literal_column('lower(email)')], unique=True)

    # -------------------------------------------------------------------------
    # 2. FAMILIES TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'families',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('description', sa.String(length=255), nullable=True),
        sa.Column('created_by_user_id', sa.UUID(), nullable=True),
        sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )

    # -------------------------------------------------------------------------
    # 3. FAMILY_MEMBERS TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'family_members',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('family_id', sa.UUID(), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('role', family_role_enum, nullable=False),
        sa.Column('joined_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['family_id'], ['families.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('family_id', 'user_id', name='uq_family_members_family_user')
    )
    op.create_index('idx_family_members_family', 'family_members', ['family_id'], unique=False)
    op.create_index('idx_family_members_user', 'family_members', ['user_id'], unique=False)

    # -------------------------------------------------------------------------
    # 4. PATIENT_PROFILES TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'patient_profiles',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('family_id', sa.UUID(), nullable=False),
        sa.Column('linked_user_id', sa.UUID(), nullable=True),
        sa.Column('created_by_user_id', sa.UUID(), nullable=True),
        sa.Column('first_name', sa.String(length=100), nullable=False),
        sa.Column('last_name', sa.String(length=100), nullable=False),
        sa.Column('date_of_birth', sa.Date(), nullable=True),
        sa.Column('biological_sex', biological_sex_enum, nullable=True),
        sa.Column('blood_group', sa.String(length=10), nullable=True),
        sa.Column('allergies_summary', sa.Text(), nullable=True),
        sa.Column('emergency_contact_phone', sa.String(length=32), nullable=True),
        sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['family_id'], ['families.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['linked_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('id', 'family_id', name='uq_patient_profiles_id_family')
    )
    op.create_index('idx_active_patient_profiles', 'patient_profiles', ['family_id', 'id'], unique=False, postgresql_where=sa.text('deleted_at IS NULL'))
    op.create_index('idx_patient_profiles_family', 'patient_profiles', ['family_id'], unique=False)
    op.create_index('idx_patient_profiles_linked_user', 'patient_profiles', ['linked_user_id'], unique=False, postgresql_where=sa.text('linked_user_id IS NOT NULL'))

    # -------------------------------------------------------------------------
    # 5. PATIENT_PROFILE_ACCESS TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'patient_profile_access',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('family_id', sa.UUID(), nullable=False),
        sa.Column('profile_id', sa.UUID(), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('access_level', profile_access_level_enum, nullable=False),
        sa.Column('granted_by_user_id', sa.UUID(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['family_id', 'user_id'], ['family_members.family_id', 'family_members.user_id'], name='fk_profile_access_member_family', ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['granted_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['profile_id', 'family_id'], ['patient_profiles.id', 'patient_profiles.family_id'], name='fk_profile_access_profile_family', ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('profile_id', 'user_id', name='uq_profile_user_access')
    )
    op.create_index('idx_profile_access_lookup', 'patient_profile_access', ['user_id', 'profile_id', 'access_level'], unique=False)
    op.create_index('idx_profile_access_profile', 'patient_profile_access', ['profile_id'], unique=False)

    # -------------------------------------------------------------------------
    # 6. MEDICAL_DOCUMENTS TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'medical_documents',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('profile_id', sa.UUID(), nullable=False),
        sa.Column('uploaded_by_user_id', sa.UUID(), nullable=True),
        sa.Column('storage_provider', storage_provider_enum, nullable=False),
        sa.Column('storage_path', sa.String(length=1024), nullable=False),
        sa.Column('original_file_name', sa.String(length=255), nullable=False),
        sa.Column('mime_type', sa.String(length=100), nullable=False),
        sa.Column('file_size_bytes', sa.BigInteger(), nullable=False),
        sa.Column('file_hash_sha256', sa.String(length=64), nullable=False),
        sa.Column('category', document_category_enum, nullable=False),
        sa.Column('document_date', sa.Date(), nullable=True),
        sa.Column('title', sa.String(length=200), nullable=False),
        sa.Column('doctor_or_facility', sa.String(length=200), nullable=True),
        sa.Column('upload_status', upload_status_enum, nullable=False),
        sa.Column('processing_status', processing_status_enum, nullable=False),
        sa.Column('processing_error', sa.Text(), nullable=True),
        sa.Column('raw_extracted_data', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=True),
        sa.Column('uploaded_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('processing_started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('processing_completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deleted_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('deleted_by_user_id', sa.UUID(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint(
            "(  (upload_status = 'PENDING' AND uploaded_at IS NULL AND processing_status = 'UNPROCESSED' AND processing_started_at IS NULL AND processing_completed_at IS NULL)  "
            "OR (upload_status = 'FAILED' AND uploaded_at IS NULL AND processing_status IN ('UNPROCESSED', 'FAILED') AND processing_started_at IS NULL AND processing_completed_at IS NULL)  "
            "OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status IN ('UNPROCESSED', 'QUEUED') AND processing_started_at IS NULL AND processing_completed_at IS NULL)  "
            "OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status = 'PROCESSING' AND processing_started_at IS NOT NULL AND processing_completed_at IS NULL AND processing_started_at >= uploaded_at)  "
            "OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status = 'EXTRACTED' AND processing_started_at IS NOT NULL AND processing_completed_at IS NOT NULL AND processing_completed_at >= processing_started_at AND processing_started_at >= uploaded_at)  "
            "OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status = 'FAILED' AND ((processing_started_at IS NULL AND processing_completed_at IS NULL) OR (processing_started_at IS NOT NULL AND processing_completed_at IS NOT NULL AND processing_completed_at >= processing_started_at) OR (processing_started_at IS NOT NULL AND processing_completed_at IS NULL))))",
            name='chk_doc_processing_after_upload'
        ),
        sa.CheckConstraint("file_hash_sha256 ~ '^[a-fA-F0-9]{64}$'", name='chk_doc_sha256_hex'),
        sa.CheckConstraint('file_size_bytes > 0', name='chk_doc_file_size_positive'),
        sa.ForeignKeyConstraint(['deleted_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['profile_id'], ['patient_profiles.id'], ondelete='RESTRICT'),
        sa.ForeignKeyConstraint(['uploaded_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('storage_provider', 'storage_path', name='uq_documents_provider_path')
    )
    op.create_index('idx_active_medical_documents', 'medical_documents', ['profile_id', 'id'], unique=False, postgresql_where=sa.text('deleted_at IS NULL'))
    op.create_index('idx_document_processing_queue', 'medical_documents', ['processing_status', 'created_at'], unique=False, postgresql_where=sa.text("processing_status IN ('UNPROCESSED', 'QUEUED')"))
    op.create_index('idx_medical_documents_hash', 'medical_documents', ['file_hash_sha256'], unique=False)
    op.create_index('idx_medical_documents_profile_date', 'medical_documents', ['profile_id', sa.literal_column('document_date DESC NULLS LAST')], unique=False)

    # -------------------------------------------------------------------------
    # 7. AUDIT_LOGS TABLE (Decoupled historical log with standalone UUIDs)
    # -------------------------------------------------------------------------
    op.create_table(
        'audit_logs',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('actor_type', audit_actor_type_enum, nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=True),
        sa.Column('family_id', sa.UUID(), nullable=True),
        sa.Column('patient_profile_id', sa.UUID(), nullable=True),
        sa.Column('request_id', sa.String(length=64), nullable=True),
        sa.Column('action', sa.String(length=64), nullable=False),
        sa.Column('resource_type', sa.String(length=64), nullable=False),
        sa.Column('resource_id', sa.UUID(), nullable=True),
        sa.Column('outcome', audit_outcome_enum, nullable=False),
        sa.Column('ip_address', sa.String(length=45), nullable=True),
        sa.Column('user_agent', sa.String(length=512), nullable=True),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('details', postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index('idx_audit_logs_profile_time', 'audit_logs', ['patient_profile_id', sa.literal_column('created_at DESC')], unique=False)
    op.create_index('idx_audit_logs_request', 'audit_logs', ['request_id'], unique=False, postgresql_where=sa.text('request_id IS NOT NULL'))
    op.create_index('idx_audit_logs_user_time', 'audit_logs', ['user_id', sa.literal_column('created_at DESC')], unique=False)


def downgrade() -> None:
    # -------------------------------------------------------------------------
    # DROP TABLES IN REVERSE DEPENDENCY ORDER
    # -------------------------------------------------------------------------
    op.drop_index('idx_audit_logs_user_time', table_name='audit_logs')
    op.drop_index('idx_audit_logs_request', table_name='audit_logs', postgresql_where=sa.text('request_id IS NOT NULL'))
    op.drop_index('idx_audit_logs_profile_time', table_name='audit_logs')
    op.drop_table('audit_logs')

    op.drop_index('idx_profile_access_profile', table_name='patient_profile_access')
    op.drop_index('idx_profile_access_lookup', table_name='patient_profile_access')
    op.drop_table('patient_profile_access')

    op.drop_index('idx_medical_documents_profile_date', table_name='medical_documents')
    op.drop_index('idx_medical_documents_hash', table_name='medical_documents')
    op.drop_index('idx_document_processing_queue', table_name='medical_documents', postgresql_where=sa.text("processing_status IN ('UNPROCESSED', 'QUEUED')"))
    op.drop_index('idx_active_medical_documents', table_name='medical_documents', postgresql_where=sa.text('deleted_at IS NULL'))
    op.drop_table('medical_documents')

    op.drop_index('idx_patient_profiles_linked_user', table_name='patient_profiles', postgresql_where=sa.text('linked_user_id IS NOT NULL'))
    op.drop_index('idx_patient_profiles_family', table_name='patient_profiles')
    op.drop_index('idx_active_patient_profiles', table_name='patient_profiles', postgresql_where=sa.text('deleted_at IS NULL'))
    op.drop_table('patient_profiles')

    op.drop_index('idx_family_members_user', table_name='family_members')
    op.drop_index('idx_family_members_family', table_name='family_members')
    op.drop_table('family_members')

    op.drop_table('families')

    op.drop_index('uq_users_email_lower', table_name='users')
    op.drop_table('users')

    # -------------------------------------------------------------------------
    # DROP ENUMS SAFELY IN POSTGRESQL
    # -------------------------------------------------------------------------
    bind = op.get_bind()
    audit_outcome_enum.drop(bind, checkfirst=True)
    audit_actor_type_enum.drop(bind, checkfirst=True)
    document_category_enum.drop(bind, checkfirst=True)
    processing_status_enum.drop(bind, checkfirst=True)
    upload_status_enum.drop(bind, checkfirst=True)
    storage_provider_enum.drop(bind, checkfirst=True)
    profile_access_level_enum.drop(bind, checkfirst=True)
    biological_sex_enum.drop(bind, checkfirst=True)
    family_role_enum.drop(bind, checkfirst=True)
    account_status_enum.drop(bind, checkfirst=True)

