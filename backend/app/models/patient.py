import uuid
from datetime import date, datetime, timezone
from typing import Optional, List, TYPE_CHECKING
from sqlalchemy import (
    String, Date, DateTime, ForeignKey, 
    ForeignKeyConstraint, UniqueConstraint, Enum, Text, text, Index, and_
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import BiologicalSex, ProfileAccessLevel

if TYPE_CHECKING:
    from app.models.user import User
    from app.models.family import Family
    from app.models.document import MedicalDocument


class PatientProfile(Base):
    __tablename__ = "patient_profiles"
    __table_args__ = (
        UniqueConstraint("id", "family_id", name="uq_patient_profiles_id_family"),
        Index("idx_patient_profiles_family", "family_id"),
        Index("idx_patient_profiles_linked_user", "linked_user_id", postgresql_where=text("linked_user_id IS NOT NULL")),
        Index("idx_active_patient_profiles", "family_id", "id", postgresql_where=text("deleted_at IS NULL")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    family_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("families.id", ondelete="RESTRICT"),
        nullable=False,
    )
    linked_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    first_name: Mapped[str] = mapped_column(String(100), nullable=False)
    last_name: Mapped[str] = mapped_column(String(100), nullable=False)
    date_of_birth: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    biological_sex: Mapped[Optional[BiologicalSex]] = mapped_column(
        Enum(BiologicalSex, name="biological_sex"),
        nullable=True,
        default=None,
    )
    blood_group: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    allergies_summary: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    emergency_contact_phone: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("now()"),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("now()"),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    # Relationships
    family: Mapped["Family"] = relationship("Family", back_populates="patient_profiles")
    creator: Mapped[Optional["User"]] = relationship(
        "User",
        back_populates="created_patient_profiles",
        foreign_keys=[created_by_user_id],
    )
    linked_user: Mapped[Optional["User"]] = relationship(
        "User",
        back_populates="linked_patient_profiles",
        foreign_keys=[linked_user_id],
    )
    access_grants: Mapped[List["PatientProfileAccess"]] = relationship(
        "PatientProfileAccess",
        back_populates="profile",
        cascade="all, delete-orphan",
        primaryjoin="and_(PatientProfile.id == PatientProfileAccess.profile_id, PatientProfile.family_id == PatientProfileAccess.family_id)",
        foreign_keys="[PatientProfileAccess.profile_id, PatientProfileAccess.family_id]",
    )
    documents: Mapped[List["MedicalDocument"]] = relationship(
        "MedicalDocument",
        back_populates="profile",
    )


class PatientProfileAccess(Base):
    __tablename__ = "patient_profile_access"
    __table_args__ = (
        UniqueConstraint("profile_id", "user_id", name="uq_profile_user_access"),
        ForeignKeyConstraint(
            ["profile_id", "family_id"],
            ["patient_profiles.id", "patient_profiles.family_id"],
            ondelete="CASCADE",
            name="fk_profile_access_profile_family",
        ),
        ForeignKeyConstraint(
            ["family_id", "user_id"],
            ["family_members.family_id", "family_members.user_id"],
            ondelete="CASCADE",
            name="fk_profile_access_member_family",
        ),
        Index("idx_profile_access_lookup", "user_id", "profile_id", "access_level"),
        Index("idx_profile_access_profile", "profile_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    family_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    profile_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)

    access_level: Mapped[ProfileAccessLevel] = mapped_column(
        Enum(ProfileAccessLevel, name="profile_access_level"),
        default=ProfileAccessLevel.VIEWER,
        nullable=False,
    )
    granted_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("now()"),
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=text("now()"),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    # Relationships
    profile: Mapped["PatientProfile"] = relationship(
        "PatientProfile",
        back_populates="access_grants",
        primaryjoin="and_(PatientProfile.id == PatientProfileAccess.profile_id, PatientProfile.family_id == PatientProfileAccess.family_id)",
        foreign_keys=[profile_id, family_id],
    )
    user: Mapped["User"] = relationship(
        "User",
        back_populates="profile_access_grants",
        primaryjoin="User.id == PatientProfileAccess.user_id",
        foreign_keys=[user_id],
    )
    grantor: Mapped[Optional["User"]] = relationship(
        "User",
        back_populates="granted_profile_accesses",
        foreign_keys=[granted_by_user_id],
    )
