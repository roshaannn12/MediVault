import uuid
from datetime import datetime
from typing import Optional, TYPE_CHECKING
from sqlalchemy import (
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    UniqueConstraint,
    CheckConstraint,
    text,
    Index,
)
from sqlalchemy.dialects.postgresql import UUID, BYTEA
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base

if TYPE_CHECKING:
    from app.models.session import UserSession


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    __table_args__ = (
        UniqueConstraint("id", "session_id", name="uq_refresh_tokens_id_session"),
        UniqueConstraint("replaced_by_token_id", name="uq_refresh_tokens_replaced_by"),
        ForeignKeyConstraint(
            ["replaced_by_token_id", "session_id"],
            ["refresh_tokens.id", "refresh_tokens.session_id"],
            ondelete="NO ACTION",
            deferrable=True,
            initially="DEFERRED",
            name="fk_rt_replaced_by_same_session",
        ),
        CheckConstraint("expires_at > issued_at", name="chk_rt_expires_after_issued"),
        CheckConstraint(
            "NOT (consumed_at IS NOT NULL AND revoked_at IS NOT NULL)",
            name="chk_rt_not_consumed_and_revoked",
        ),
        CheckConstraint(
            "(consumed_at IS NULL AND replaced_by_token_id IS NULL) "
            "OR (consumed_at IS NOT NULL AND replaced_by_token_id IS NOT NULL)",
            name="chk_rt_consumed_has_successor",
        ),
        CheckConstraint(
            "replaced_by_token_id IS NULL OR replaced_by_token_id <> id",
            name="chk_rt_no_self_replacement",
        ),
        Index("idx_refresh_tokens_session", "session_id"),
        Index(
            "idx_refresh_tokens_expires",
            "expires_at",
            postgresql_where=text("consumed_at IS NULL AND revoked_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    session_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("user_sessions.id", ondelete="CASCADE"),
        nullable=False,
    )

    token_hash: Mapped[bytes] = mapped_column(
        BYTEA(),
        unique=True,
        nullable=False,
    )

    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("now()"),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    consumed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    replaced_by_token_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
    )

    # Relationships
    session: Mapped["UserSession"] = relationship(
        "UserSession",
        back_populates="refresh_tokens",
        foreign_keys=[session_id],
    )
    successor: Mapped[Optional["RefreshToken"]] = relationship(
        "RefreshToken",
        primaryjoin=(
            "and_(foreign(RefreshToken.replaced_by_token_id) == remote(RefreshToken.id), "
            "RefreshToken.session_id == remote(RefreshToken.session_id))"
        ),
        uselist=False,
    )
