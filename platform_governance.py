"""Platform governance — RBAC, audit logging, compliance controls, access reviews."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class DataZone(Enum):
    RAW = "raw"
    CURATED = "curated"
    ANALYTICAL = "analytical"
    GOLD = "gold"


class PrivilegeLevel(Enum):
    READ = "read"
    WRITE = "write"
    MANAGE = "manage"
    ADMIN = "admin"


class PrincipalType(Enum):
    USER = "user"
    SERVICE_PRINCIPAL = "service_principal"
    GROUP = "group"


class AccessReviewStatus(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REVOKED = "revoked"
    ESCALATED = "escalated"


class AuditEventType(Enum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    PERMISSION_CHANGE = "permission_change"
    LOGIN = "login"
    CLUSTER_START = "cluster_start"
    CLUSTER_TERMINATE = "cluster_terminate"
    JOB_RUN = "job_run"


class ComplianceStatus(Enum):
    COMPLIANT = "compliant"
    NON_COMPLIANT = "non_compliant"
    UNDER_REVIEW = "under_review"
    REMEDIATED = "remediated"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class RbacAssignment:
    principal_id: str
    principal_type: PrincipalType
    data_zone: DataZone
    privilege_level: PrivilegeLevel
    granted_by: str
    review_status: AccessReviewStatus = AccessReviewStatus.APPROVED

    def is_active(self) -> bool:
        return self.review_status == AccessReviewStatus.APPROVED

    def needs_review(self) -> bool:
        return self.review_status == AccessReviewStatus.PENDING

    def is_admin_level(self) -> bool:
        return self.privilege_level == PrivilegeLevel.ADMIN


@dataclass
class AuditLogEntry:
    event_id: str
    event_type: AuditEventType
    principal_id: str
    resource_path: str
    data_zone: DataZone
    timestamp_epoch: int
    workspace_name: str
    success: bool = True
    metadata: dict = field(default_factory=dict)

    def is_privileged_action(self) -> bool:
        return self.event_type in (
            AuditEventType.PERMISSION_CHANGE,
            AuditEventType.DELETE,
        )


@dataclass
class ComplianceControl:
    control_id: str
    control_name: str
    description: str
    status: ComplianceStatus = ComplianceStatus.UNDER_REVIEW
    evidence_path: Optional[str] = None
    last_reviewed_epoch: Optional[int] = None

    def is_compliant(self) -> bool:
        return self.status == ComplianceStatus.COMPLIANT

    def requires_evidence(self) -> bool:
        return self.evidence_path is None and self.status != ComplianceStatus.NON_COMPLIANT


@dataclass
class AccessReview:
    review_id: str
    principal_id: str
    data_zone: DataZone
    privilege_level: PrivilegeLevel
    reviewer: str
    status: AccessReviewStatus = AccessReviewStatus.PENDING

    def approve(self) -> None:
        self.status = AccessReviewStatus.APPROVED

    def revoke(self) -> None:
        self.status = AccessReviewStatus.REVOKED

    def escalate(self) -> None:
        self.status = AccessReviewStatus.ESCALATED

    def is_pending(self) -> bool:
        return self.status == AccessReviewStatus.PENDING


# ---------------------------------------------------------------------------
# PlatformGovernance
# ---------------------------------------------------------------------------

class PlatformGovernance:
    """Manages RBAC, audit logs, compliance controls, and access review workflows."""

    def __init__(self, platform_name: str, audit_retention_days: int = 395) -> None:
        self.platform_name = platform_name
        self.audit_retention_days = audit_retention_days
        self._rbac_assignments: list[RbacAssignment] = []
        self._audit_log: list[AuditLogEntry] = []
        self._compliance_controls: dict[str, ComplianceControl] = {}
        self._access_reviews: list[AccessReview] = []

    # --- RBAC ---

    def grant_access(self, assignment: RbacAssignment) -> None:
        self._rbac_assignments.append(assignment)

    def revoke_access(self, principal_id: str, data_zone: DataZone) -> bool:
        for a in self._rbac_assignments:
            if a.principal_id == principal_id and a.data_zone == data_zone and a.is_active():
                a.review_status = AccessReviewStatus.REVOKED
                return True
        return False

    def active_assignments(self) -> list[RbacAssignment]:
        return [a for a in self._rbac_assignments if a.is_active()]

    def assignments_for_zone(self, zone: DataZone) -> list[RbacAssignment]:
        return [a for a in self._rbac_assignments if a.data_zone == zone and a.is_active()]

    def admin_assignments(self) -> list[RbacAssignment]:
        return [a for a in self._rbac_assignments if a.is_admin_level() and a.is_active()]

    def principals_with_zone_access(self, zone: DataZone) -> list[str]:
        return [a.principal_id for a in self.assignments_for_zone(zone)]

    # --- Audit log ---

    def record_event(self, entry: AuditLogEntry) -> None:
        self._audit_log.append(entry)

    def audit_events_by_type(self, event_type: AuditEventType) -> list[AuditLogEntry]:
        return [e for e in self._audit_log if e.event_type == event_type]

    def privileged_events(self) -> list[AuditLogEntry]:
        return [e for e in self._audit_log if e.is_privileged_action()]

    def failed_events(self) -> list[AuditLogEntry]:
        return [e for e in self._audit_log if not e.success]

    def events_for_principal(self, principal_id: str) -> list[AuditLogEntry]:
        return [e for e in self._audit_log if e.principal_id == principal_id]

    # --- Compliance controls ---

    def register_control(self, control: ComplianceControl) -> None:
        self._compliance_controls[control.control_id] = control

    def get_control(self, control_id: str) -> Optional[ComplianceControl]:
        return self._compliance_controls.get(control_id)

    def compliant_controls(self) -> list[ComplianceControl]:
        return [c for c in self._compliance_controls.values() if c.is_compliant()]

    def non_compliant_controls(self) -> list[ComplianceControl]:
        return [c for c in self._compliance_controls.values()
                if c.status == ComplianceStatus.NON_COMPLIANT]

    def controls_needing_evidence(self) -> list[ComplianceControl]:
        return [c for c in self._compliance_controls.values() if c.requires_evidence()]

    def compliance_score(self) -> float:
        total = len(self._compliance_controls)
        if total == 0:
            return 0.0
        compliant = len(self.compliant_controls())
        return round((compliant / total) * 100, 2)

    # --- Access reviews ---

    def create_access_review(self, review: AccessReview) -> None:
        self._access_reviews.append(review)

    def pending_reviews(self) -> list[AccessReview]:
        return [r for r in self._access_reviews if r.is_pending()]

    def complete_review(self, review_id: str, approve: bool) -> bool:
        for r in self._access_reviews:
            if r.review_id == review_id and r.is_pending():
                if approve:
                    r.approve()
                else:
                    r.revoke()
                return True
        return False

    def governance_summary(self) -> dict:
        return {
            "platform_name": self.platform_name,
            "audit_retention_days": self.audit_retention_days,
            "active_rbac_assignments": len(self.active_assignments()),
            "admin_assignments": len(self.admin_assignments()),
            "audit_events": len(self._audit_log),
            "privileged_events": len(self.privileged_events()),
            "total_controls": len(self._compliance_controls),
            "compliant_controls": len(self.compliant_controls()),
            "compliance_score_pct": self.compliance_score(),
            "pending_access_reviews": len(self.pending_reviews()),
        }
