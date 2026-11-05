import uuid
from datetime import date, datetime, timezone
from typing import Optional, TYPE_CHECKING
from sqlalchemy import (
    String, BigInteger, Date, DateTime, 
    ForeignKey, UniqueConstraint, CheckConstraint, Enum, Text, text, Index
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.enums import StorageProvider, UploadStatus, ProcessingStatus, DocumentCategory

if TYPE_CHECKING:
    from app.models.user import User
    from app.models.patient import PatientProfile


class MedicalDocument(Base):
    __tablename__ = "medical_documents"
    __table_args__ = (
        UniqueConstraint("storage_provider", "storage_path", name="uq_documents_provider_path"),
        CheckConstraint("file_size_bytes > 0", name="chk_doc_file_size_positive"),
        CheckConstraint("file_hash_sha256 ~ '^[a-fA-F0-9]{64}$'", name="chk_doc_sha256_hex"),
        CheckConstraint(
            "("
            "  (upload_status = 'PENDING' AND uploaded_at IS NULL AND processing_status = 'UNPROCESSED' AND processing_started_at IS NULL AND processing_completed_at IS NULL)"
            "  OR (upload_status = 'FAILED' AND uploaded_at IS NULL AND processing_status IN ('UNPROCESSED', 'FAILED') AND processing_started_at IS NULL AND processing_completed_at IS NULL)"
            "  OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status IN ('UNPROCESSED', 'QUEUED') AND processing_started_at IS NULL AND processing_completed_at IS NULL)"
            "  OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status = 'PROCESSING' AND processing_started_at IS NOT NULL AND processing_completed_at IS NULL AND processing_started_at >= uploaded_at)"
            "  OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status = 'EXTRACTED' AND processing_started_at IS NOT NULL AND processing_completed_at IS NOT NULL AND processing_completed_at >= processing_started_at AND processing_started_at >= uploaded_at)"
            "  OR (upload_status = 'COMPLETED' AND uploaded_at IS NOT NULL AND processing_status = 'FAILED' AND ((processing_started_at IS NULL AND processing_completed_at IS NULL) OR (processing_started_at IS NOT NULL AND processing_completed_at IS NOT NULL AND processing_completed_at >= processing_started_at) OR (processing_started_at IS NOT NULL AND processing_completed_at IS NULL)))"
            ")",
            name="chk_doc_processing_after_upload",
        ),
        Index("idx_medical_documents_profile_date", "profile_id", text("document_date DESC NULLS LAST")),
        Index("idx_medical_documents_hash", "file_hash_sha256"),
        Index("idx_active_medical_documents", "profile_id", "id", postgresql_where=text("deleted_at IS NULL")),
        Index("idx_document_processing_queue", "processing_status", "created_at", postgresql_where=text("processing_status IN ('UNPROCESSED', 'QUEUED')")),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
        server_default=text("gen_random_uuid()"),
    )
    profile_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("patient_profiles.id", ondelete="RESTRICT"),
        nullable=False,
    )
    uploaded_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    storage_provider: Mapped[StorageProvider] = mapped_column(
        Enum(StorageProvider, name="storage_provider"),
        default=StorageProvider.LOCAL,
        nullable=False,
    )
    storage_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    original_file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(100), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    file_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    category: Mapped[DocumentCategory] = mapped_column(
        Enum(DocumentCategory, name="document_category"),
        default=DocumentCategory.OTHER,
        nullable=False,
    )
    document_date: Mapped[Optional[date]] = mapped_column(Date, nullable=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    doctor_or_facility: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)

    upload_status: Mapped[UploadStatus] = mapped_column(
        Enum(UploadStatus, name="upload_status"),
        default=UploadStatus.PENDING,
        nullable=False,
    )
    processing_status: Mapped[ProcessingStatus] = mapped_column(
        Enum(ProcessingStatus, name="processing_status"),
        default=ProcessingStatus.UNPROCESSED,
        nullable=False,
    )
    processing_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    raw_extracted_data: Mapped[Optional[dict]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"), nullable=True)

    uploaded_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    processing_started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    processing_completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_by_user_id: Mapped[Optional[uuid.UUID]] = mapped_column(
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
    profile: Mapped["PatientProfile"] = relationship("PatientProfile", back_populates="documents")
    uploader: Mapped[Optional["User"]] = relationship(
        "User",
        back_populates="uploaded_documents",
        foreign_keys=[uploaded_by_user_id],
    )
