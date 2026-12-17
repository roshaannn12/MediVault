import uuid
from datetime import datetime, timezone
from typing import Optional, List, TYPE_CHECKING
from sqlalchemy import String, DateTime, Enum, CheckConstraint, text, Index
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import AccountStatus

if TYPE_CHECKING:
    from app.models.family import Family, FamilyMember
    from app.models.patient import PatientProfile, PatientProfileAccess
    from app.models.document import MedicalDocument
    from app.models.session import UserSession
    from app.models.auth_token import AuthToken


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("char_length(btrim(display_name)) >= 1", name="chk_users_display_name_non_empty"),
        Index("uq_users_email_lower", text("lower(email)"), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    phone_number: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    status: Mapped[AccountStatus] = mapped_column(
        Enum(AccountStatus, name="account_status"),
        default=AccountStatus.PENDING_VERIFICATION,
        nullable=False,
    )

    email_verified_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    deactivated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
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
    family_memberships: Mapped[List["FamilyMember"]] = relationship(
        "FamilyMember",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    created_families: Mapped[List["Family"]] = relationship(
        "Family",
        back_populates="creator",
        foreign_keys="[Family.created_by_user_id]",
    )
    created_patient_profiles: Mapped[List["PatientProfile"]] = relationship(
        "PatientProfile",
        back_populates="creator",
        foreign_keys="[PatientProfile.created_by_user_id]",
    )
    linked_patient_profiles: Mapped[List["PatientProfile"]] = relationship(
        "PatientProfile",
        back_populates="linked_user",
        foreign_keys="[PatientProfile.linked_user_id]",
    )
    profile_access_grants: Mapped[List["PatientProfileAccess"]] = relationship(
        "PatientProfileAccess",
        back_populates="user",
        primaryjoin="User.id == PatientProfileAccess.user_id",
        foreign_keys="[PatientProfileAccess.user_id]",
    )
    granted_profile_accesses: Mapped[List["PatientProfileAccess"]] = relationship(
        "PatientProfileAccess",
        back_populates="grantor",
        foreign_keys="[PatientProfileAccess.granted_by_user_id]",
    )
    uploaded_documents: Mapped[List["MedicalDocument"]] = relationship(
        "MedicalDocument",
        back_populates="uploader",
        foreign_keys="[MedicalDocument.uploaded_by_user_id]",
    )
    sessions: Mapped[List["UserSession"]] = relationship(
        "UserSession",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    auth_tokens: Mapped[List["AuthToken"]] = relationship(
        "AuthToken",
        back_populates="user",
        cascade="all, delete-orphan",
    )
