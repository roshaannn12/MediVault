"""Account status and clinical access guard helpers.

Preserves strict separation between:
1. Account authentication/verification status (User.status, User.email_verified_at)
2. Family membership (FamilyMember)
3. Explicit PatientProfileAccess ACLs (MANAGING_GUARDIAN, EDITOR, VIEWER)
"""
from uuid import UUID
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.enums import AccountStatus, ProfileAccessLevel
from app.models.family import FamilyMember
from app.models.patient import PatientProfile, PatientProfileAccess
from app.models.user import User


class AccountAccessError(Exception):
    """Raised when an account's verification or lifecycle status blocks access."""

    def __init__(self, detail: str, status_code: int = 403) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


class ClinicalAuthorizationError(Exception):
    """Raised when a verified user lacks family or profile-level authorization."""

    def __init__(self, detail: str = "Access denied.", status_code: int = 403) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


def ensure_user_can_authenticate(user: User) -> User:
    """Verify a user account is verified, active, and not deleted/disabled.

    Blocks login or session creation for unverified or non-active accounts.
    """
    if user.deleted_at is not None:
        raise AccountAccessError("Account is not active.", status_code=403)

    if user.email_verified_at is None or user.status == AccountStatus.PENDING_VERIFICATION:
        raise AccountAccessError(
            "Email verification is required before accessing this resource.",
            status_code=403,
        )

    if user.status != AccountStatus.ACTIVE:
        raise AccountAccessError("Account is not active.", status_code=403)

    return user


def ensure_user_can_access_clinical_resources(user: User) -> User:
    """Enforce that only verified, active accounts may attempt clinical operations
    (accessing patient records, uploading medical documents, or creating patient profiles).

    Passing this check does NOT grant access to any family or patient profile;
    callers must still enforce FamilyMember and PatientProfileAccess ACL rules.
    """
    return ensure_user_can_authenticate(user)


def require_patient_profile_access(
    db: Session,
    user: User,
    profile_id: UUID,
    allowed_levels: set[ProfileAccessLevel],
) -> PatientProfileAccess:
    """Enforce account verification first, then family membership and profile ACL.

    Explicitly never grants access via `PatientProfile.linked_user_id` alone.
    """
    ensure_user_can_access_clinical_resources(user)

    profile = db.scalar(
        select(PatientProfile).where(
            PatientProfile.id == profile_id,
            PatientProfile.deleted_at.is_(None),
        )
    )
    if profile is None:
        raise ClinicalAuthorizationError("Patient profile not found.", status_code=404)

    membership = db.scalar(
        select(FamilyMember).where(
            FamilyMember.family_id == profile.family_id,
            FamilyMember.user_id == user.id,
        )
    )
    if membership is None:
        raise ClinicalAuthorizationError("Access denied.", status_code=403)

    acl_grant = db.scalar(
        select(PatientProfileAccess).where(
            PatientProfileAccess.family_id == profile.family_id,
            PatientProfileAccess.profile_id == profile.id,
            PatientProfileAccess.user_id == user.id,
        )
    )
    if acl_grant is None or acl_grant.access_level not in allowed_levels:
        raise ClinicalAuthorizationError("Access denied.", status_code=403)

    return acl_grant

