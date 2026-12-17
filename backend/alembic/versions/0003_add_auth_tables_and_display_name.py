"""Add authentication tables and display_name column

Revision ID: 7c2e1397dabe
Revises: 0002_core_entities
Create Date: 2026-11-24 17:42:05.502379

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = '7c2e1397dabe'
down_revision: Union[str, Sequence[str], None] = '0002_core_entities'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# New enum type introduced by this migration
auth_token_purpose_enum = sa.Enum(
    'EMAIL_VERIFICATION', 'PASSWORD_RESET',
    name='auth_token_purpose',
)


def upgrade() -> None:
    """Add display_name to users, create user_sessions, refresh_tokens, and auth_tokens tables."""

    # -------------------------------------------------------------------------
    # 1. ADD display_name TO users (safe backfill strategy)
    # -------------------------------------------------------------------------
    # Step 1: Add column as nullable first (safe for tables with existing data)
    op.add_column('users', sa.Column('display_name', sa.String(length=100), nullable=True))

    # Step 2: Safely backfill existing rows without truncating full_name itself.
    # full_name is VARCHAR(120) while display_name is VARCHAR(100):
    # - Trim whitespace.
    # - If > 100 chars, explicitly abbreviate to 97 chars + '...' (100 chars total).
    # - If blank/whitespace-only, fall back to email local-part or 'User'.
    op.execute(
        """
        UPDATE users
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

    # Step 3: Enforce NOT NULL and non-empty invariant after backfill completes
    op.alter_column('users', 'display_name', nullable=False)
    op.create_check_constraint(
        'chk_users_display_name_non_empty',
        'users',
        'char_length(btrim(display_name)) >= 1',
    )

    # -------------------------------------------------------------------------
    # 2. AUTH_TOKENS TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'auth_tokens',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('token_hash', postgresql.BYTEA(), nullable=False),
        sa.Column('purpose', auth_token_purpose_enum, nullable=False),
        sa.Column('target_email', sa.String(length=255), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(purpose = 'EMAIL_VERIFICATION' AND target_email IS NOT NULL) "
            "OR (purpose = 'PASSWORD_RESET' AND target_email IS NULL)",
            name='chk_at_purpose_target_email',
        ),
        sa.CheckConstraint(
            'NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)',
            name='chk_at_not_consumed_and_revoked',
        ),
        sa.CheckConstraint('expires_at > created_at', name='chk_at_expires_after_created'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('token_hash'),
    )
    op.create_index(
        'idx_auth_tokens_expires', 'auth_tokens', ['expires_at'], unique=False,
        postgresql_where=sa.text('consumed_at IS NULL AND revoked_at IS NULL'),
    )
    op.create_index('idx_auth_tokens_user', 'auth_tokens', ['user_id'], unique=False)
    op.create_index(
        'idx_auth_tokens_user_purpose_active', 'auth_tokens', ['user_id', 'purpose'], unique=False,
        postgresql_where=sa.text('consumed_at IS NULL AND revoked_at IS NULL'),
    )

    # -------------------------------------------------------------------------
    # 3. USER_SESSIONS TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'user_sessions',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('user_id', sa.UUID(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('last_used_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoke_reason', sa.String(length=255), nullable=True),
        sa.Column('ip_address', postgresql.INET(), nullable=True),
        sa.Column('user_agent', sa.Text(), nullable=True),
        sa.CheckConstraint(
            '(revoked_at IS NULL AND revoke_reason IS NULL) OR (revoked_at IS NOT NULL)',
            name='chk_session_revoke_consistency',
        ),
        sa.CheckConstraint('expires_at > created_at', name='chk_session_expires_after_created'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(
        'idx_user_sessions_expires', 'user_sessions', ['expires_at'], unique=False,
        postgresql_where=sa.text('revoked_at IS NULL'),
    )
    op.create_index('idx_user_sessions_user', 'user_sessions', ['user_id'], unique=False)

    # -------------------------------------------------------------------------
    # 4. REFRESH_TOKENS TABLE
    # -------------------------------------------------------------------------
    op.create_table(
        'refresh_tokens',
        sa.Column('id', sa.UUID(), server_default=sa.text('gen_random_uuid()'), nullable=False),
        sa.Column('session_id', sa.UUID(), nullable=False),
        sa.Column('token_hash', postgresql.BYTEA(), nullable=False),
        sa.Column('issued_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('consumed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('replaced_by_token_id', sa.UUID(), nullable=True),
        sa.CheckConstraint(
            '(consumed_at IS NULL AND replaced_by_token_id IS NULL) '
            'OR (consumed_at IS NOT NULL AND replaced_by_token_id IS NOT NULL)',
            name='chk_rt_consumed_has_successor',
        ),
        sa.CheckConstraint(
            'NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)',
            name='chk_rt_not_consumed_and_revoked',
        ),
        sa.CheckConstraint('expires_at > issued_at', name='chk_rt_expires_after_issued'),
        sa.CheckConstraint(
            'replaced_by_token_id IS NULL OR replaced_by_token_id <> id',
            name='chk_rt_no_self_replacement',
        ),
        sa.ForeignKeyConstraint(['session_id'], ['user_sessions.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(
            ['replaced_by_token_id', 'session_id'],
            ['refresh_tokens.id', 'refresh_tokens.session_id'],
            name='fk_rt_replaced_by_same_session',
            ondelete='NO ACTION',
            deferrable=True,
            initially='DEFERRED',
        ),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('id', 'session_id', name='uq_refresh_tokens_id_session'),
        sa.UniqueConstraint('replaced_by_token_id', name='uq_refresh_tokens_replaced_by'),
        sa.UniqueConstraint('token_hash'),
    )
    op.create_index(
        'idx_refresh_tokens_expires', 'refresh_tokens', ['expires_at'], unique=False,
        postgresql_where=sa.text('consumed_at IS NULL AND revoked_at IS NULL'),
    )
    op.create_index('idx_refresh_tokens_session', 'refresh_tokens', ['session_id'], unique=False)


def downgrade() -> None:
    """Remove authentication tables and display_name column."""

    # -------------------------------------------------------------------------
    # DROP TABLES IN REVERSE DEPENDENCY ORDER
    # -------------------------------------------------------------------------
    op.drop_index('idx_refresh_tokens_session', table_name='refresh_tokens')
    op.drop_index(
        'idx_refresh_tokens_expires', table_name='refresh_tokens',
        postgresql_where=sa.text('consumed_at IS NULL AND revoked_at IS NULL'),
    )
    op.drop_table('refresh_tokens')

    op.drop_index('idx_user_sessions_user', table_name='user_sessions')
    op.drop_index(
        'idx_user_sessions_expires', table_name='user_sessions',
        postgresql_where=sa.text('revoked_at IS NULL'),
    )
    op.drop_table('user_sessions')

    op.drop_index(
        'idx_auth_tokens_user_purpose_active', table_name='auth_tokens',
        postgresql_where=sa.text('consumed_at IS NULL AND revoked_at IS NULL'),
    )
    op.drop_index('idx_auth_tokens_user', table_name='auth_tokens')
    op.drop_index(
        'idx_auth_tokens_expires', table_name='auth_tokens',
        postgresql_where=sa.text('consumed_at IS NULL AND revoked_at IS NULL'),
    )
    op.drop_table('auth_tokens')

    # -------------------------------------------------------------------------
    # DROP ENUM TYPES INTRODUCED BY THIS MIGRATION
    # -------------------------------------------------------------------------
    bind = op.get_bind()
    auth_token_purpose_enum.drop(bind, checkfirst=True)

    # -------------------------------------------------------------------------
    # REMOVE display_name AND ITS CHECK CONSTRAINT FROM users
    # -------------------------------------------------------------------------
    op.drop_constraint('chk_users_display_name_non_empty', 'users', type_='check')
    op.drop_column('users', 'display_name')
