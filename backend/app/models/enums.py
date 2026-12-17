import enum


class AccountStatus(str, enum.Enum):
    PENDING_VERIFICATION = "PENDING_VERIFICATION"
    ACTIVE = "ACTIVE"
    DEACTIVATED = "DEACTIVATED"
    SUSPENDED = "SUSPENDED"
    LOCKED = "LOCKED"


class FamilyRole(str, enum.Enum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    MEMBER = "MEMBER"


class BiologicalSex(str, enum.Enum):
    MALE = "MALE"
    FEMALE = "FEMALE"
    INTERSEX = "INTERSEX"
    UNSPECIFIED = "UNSPECIFIED"


class ProfileAccessLevel(str, enum.Enum):
    MANAGING_GUARDIAN = "MANAGING_GUARDIAN"
    EDITOR = "EDITOR"
    VIEWER = "VIEWER"


class StorageProvider(str, enum.Enum):
    LOCAL = "LOCAL"
    S3 = "S3"
    GCS = "GCS"
    MINIO = "MINIO"
    AZURE_BLOB = "AZURE_BLOB"


class UploadStatus(str, enum.Enum):
    PENDING = "PENDING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class ProcessingStatus(str, enum.Enum):
    UNPROCESSED = "UNPROCESSED"
    QUEUED = "QUEUED"
    PROCESSING = "PROCESSING"
    EXTRACTED = "EXTRACTED"
    FAILED = "FAILED"


class DocumentCategory(str, enum.Enum):
    LAB_REPORT = "LAB_REPORT"
    PRESCRIPTION = "PRESCRIPTION"
    DISCHARGE_SUMMARY = "DISCHARGE_SUMMARY"
    IMAGING = "IMAGING"
    CONSULTATION_NOTE = "CONSULTATION_NOTE"
    INSURANCE_CLAIM = "INSURANCE_CLAIM"
    OTHER = "OTHER"


class AuditActorType(str, enum.Enum):
    USER = "USER"
    SYSTEM_WORKER = "SYSTEM_WORKER"
    ADMIN_SUPPORT = "ADMIN_SUPPORT"
    EXTERNAL_SERVICE = "EXTERNAL_SERVICE"


class AuditOutcome(str, enum.Enum):
    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    DENIED = "DENIED"


class AuthTokenPurpose(str, enum.Enum):
    EMAIL_VERIFICATION = "EMAIL_VERIFICATION"
    PASSWORD_RESET = "PASSWORD_RESET"

