"""Tests for PlatformGovernance — RBAC, audit logging, compliance controls, access reviews."""

import pytest
from platform_governance import (
    PlatformGovernance, RbacAssignment, AuditLogEntry, ComplianceControl,
    AccessReview, DataZone, PrivilegeLevel, PrincipalType,
    AccessReviewStatus, AuditEventType, ComplianceStatus
)


@pytest.fixture
def governance():
    gov = PlatformGovernance("fintech-platform", audit_retention_days=395)

    gov.grant_access(RbacAssignment(
        "user-alice", PrincipalType.USER, DataZone.GOLD,
        PrivilegeLevel.READ, "admin-bob"
    ))
    gov.grant_access(RbacAssignment(
        "sp-etl-job", PrincipalType.SERVICE_PRINCIPAL, DataZone.RAW,
        PrivilegeLevel.WRITE, "admin-bob"
    ))
    gov.grant_access(RbacAssignment(
        "user-charlie", PrincipalType.USER, DataZone.CURATED,
        PrivilegeLevel.ADMIN, "admin-bob"
    ))
    gov.grant_access(RbacAssignment(
        "group-analysts", PrincipalType.GROUP, DataZone.ANALYTICAL,
        PrivilegeLevel.READ, "admin-bob",
        review_status=AccessReviewStatus.REVOKED
    ))

    gov.record_event(AuditLogEntry(
        "evt-001", AuditEventType.READ, "user-alice",
        "/mnt/gold/transactions", DataZone.GOLD, 1700000000, "dbx-prod"
    ))
    gov.record_event(AuditLogEntry(
        "evt-002", AuditEventType.PERMISSION_CHANGE, "admin-bob",
        "/mnt/gold", DataZone.GOLD, 1700000100, "dbx-prod"
    ))
    gov.record_event(AuditLogEntry(
        "evt-003", AuditEventType.DELETE, "sp-etl-job",
        "/mnt/raw/old-data", DataZone.RAW, 1700000200, "dbx-prod",
        success=False
    ))
    gov.record_event(AuditLogEntry(
        "evt-004", AuditEventType.JOB_RUN, "sp-etl-job",
        "/jobs/ingest", DataZone.RAW, 1700000300, "dbx-prod"
    ))

    gov.register_control(ComplianceControl(
        "ctrl-001", "Audit Log Retention",
        "Audit logs retained for 395 days",
        status=ComplianceStatus.COMPLIANT,
        evidence_path="/evidence/audit-retention.pdf"
    ))
    gov.register_control(ComplianceControl(
        "ctrl-002", "RBAC Least Privilege",
        "No user has more privileges than required",
        status=ComplianceStatus.NON_COMPLIANT
    ))
    gov.register_control(ComplianceControl(
        "ctrl-003", "Access Review Cadence",
        "Quarterly access reviews completed",
        status=ComplianceStatus.UNDER_REVIEW
    ))

    gov.create_access_review(AccessReview(
        "rev-001", "user-alice", DataZone.GOLD, PrivilegeLevel.READ, "reviewer-dan"
    ))
    gov.create_access_review(AccessReview(
        "rev-002", "user-charlie", DataZone.CURATED, PrivilegeLevel.ADMIN, "reviewer-dan",
        status=AccessReviewStatus.APPROVED
    ))

    return gov


# --- RbacAssignment ---

class TestRbacAssignment:
    def test_approved_assignment_is_active(self):
        a = RbacAssignment("u", PrincipalType.USER, DataZone.RAW,
                           PrivilegeLevel.READ, "admin")
        assert a.is_active() is True

    def test_revoked_assignment_not_active(self):
        a = RbacAssignment("u", PrincipalType.USER, DataZone.RAW,
                           PrivilegeLevel.READ, "admin",
                           review_status=AccessReviewStatus.REVOKED)
        assert a.is_active() is False

    def test_pending_needs_review(self):
        a = RbacAssignment("u", PrincipalType.USER, DataZone.RAW,
                           PrivilegeLevel.READ, "admin",
                           review_status=AccessReviewStatus.PENDING)
        assert a.needs_review() is True

    def test_approved_does_not_need_review(self):
        a = RbacAssignment("u", PrincipalType.USER, DataZone.RAW,
                           PrivilegeLevel.READ, "admin")
        assert a.needs_review() is False

    def test_admin_level(self):
        a = RbacAssignment("u", PrincipalType.USER, DataZone.GOLD,
                           PrivilegeLevel.ADMIN, "admin")
        assert a.is_admin_level() is True

    def test_read_not_admin_level(self):
        a = RbacAssignment("u", PrincipalType.USER, DataZone.GOLD,
                           PrivilegeLevel.READ, "admin")
        assert a.is_admin_level() is False


# --- AuditLogEntry ---

class TestAuditLogEntry:
    def test_permission_change_is_privileged(self):
        e = AuditLogEntry("e", AuditEventType.PERMISSION_CHANGE, "u",
                          "/path", DataZone.GOLD, 0, "ws")
        assert e.is_privileged_action() is True

    def test_delete_is_privileged(self):
        e = AuditLogEntry("e", AuditEventType.DELETE, "u",
                          "/path", DataZone.RAW, 0, "ws")
        assert e.is_privileged_action() is True

    def test_read_not_privileged(self):
        e = AuditLogEntry("e", AuditEventType.READ, "u",
                          "/path", DataZone.GOLD, 0, "ws")
        assert e.is_privileged_action() is False


# --- ComplianceControl ---

class TestComplianceControl:
    def test_compliant_status(self):
        c = ComplianceControl("c", "name", "desc",
                              status=ComplianceStatus.COMPLIANT,
                              evidence_path="/evidence")
        assert c.is_compliant() is True

    def test_non_compliant_not_compliant(self):
        c = ComplianceControl("c", "name", "desc",
                              status=ComplianceStatus.NON_COMPLIANT)
        assert c.is_compliant() is False

    def test_requires_evidence_when_no_path(self):
        c = ComplianceControl("c", "name", "desc",
                              status=ComplianceStatus.UNDER_REVIEW)
        assert c.requires_evidence() is True

    def test_does_not_require_evidence_with_path(self):
        c = ComplianceControl("c", "name", "desc",
                              status=ComplianceStatus.COMPLIANT,
                              evidence_path="/evidence/file.pdf")
        assert c.requires_evidence() is False

    def test_non_compliant_does_not_require_evidence(self):
        c = ComplianceControl("c", "name", "desc",
                              status=ComplianceStatus.NON_COMPLIANT)
        assert c.requires_evidence() is False


# --- AccessReview ---

class TestAccessReview:
    def test_approve(self):
        r = AccessReview("r", "u", DataZone.RAW, PrivilegeLevel.READ, "reviewer")
        r.approve()
        assert r.status == AccessReviewStatus.APPROVED

    def test_revoke(self):
        r = AccessReview("r", "u", DataZone.RAW, PrivilegeLevel.READ, "reviewer")
        r.revoke()
        assert r.status == AccessReviewStatus.REVOKED

    def test_escalate(self):
        r = AccessReview("r", "u", DataZone.RAW, PrivilegeLevel.READ, "reviewer")
        r.escalate()
        assert r.status == AccessReviewStatus.ESCALATED

    def test_is_pending(self):
        r = AccessReview("r", "u", DataZone.RAW, PrivilegeLevel.READ, "reviewer")
        assert r.is_pending() is True

    def test_approved_not_pending(self):
        r = AccessReview("r", "u", DataZone.RAW, PrivilegeLevel.READ, "reviewer",
                         status=AccessReviewStatus.APPROVED)
        assert r.is_pending() is False


# --- PlatformGovernance ---

class TestPlatformGovernance:
    def test_active_assignments(self, governance):
        active = governance.active_assignments()
        # alice (GOLD READ), sp-etl-job (RAW WRITE), charlie (CURATED ADMIN) = 3 active
        # group-analysts is REVOKED
        assert len(active) == 3

    def test_assignments_for_zone(self, governance):
        gold_assignments = governance.assignments_for_zone(DataZone.GOLD)
        assert len(gold_assignments) == 1
        assert gold_assignments[0].principal_id == "user-alice"

    def test_admin_assignments(self, governance):
        admins = governance.admin_assignments()
        assert len(admins) == 1
        assert admins[0].principal_id == "user-charlie"

    def test_revoke_access(self, governance):
        result = governance.revoke_access("sp-etl-job", DataZone.RAW)
        assert result is True
        assert len(governance.active_assignments()) == 2

    def test_revoke_nonexistent_fails(self, governance):
        assert governance.revoke_access("nonexistent", DataZone.RAW) is False

    def test_principals_with_zone_access(self, governance):
        gold_principals = governance.principals_with_zone_access(DataZone.GOLD)
        assert "user-alice" in gold_principals

    def test_privileged_events(self, governance):
        privileged = governance.privileged_events()
        assert len(privileged) == 2  # PERMISSION_CHANGE + DELETE

    def test_failed_events(self, governance):
        failed = governance.failed_events()
        assert len(failed) == 1
        assert failed[0].event_id == "evt-003"

    def test_events_for_principal(self, governance):
        events = governance.events_for_principal("sp-etl-job")
        assert len(events) == 2

    def test_audit_events_by_type(self, governance):
        reads = governance.audit_events_by_type(AuditEventType.READ)
        assert len(reads) == 1

    def test_compliant_controls(self, governance):
        compliant = governance.compliant_controls()
        assert len(compliant) == 1
        assert compliant[0].control_id == "ctrl-001"

    def test_non_compliant_controls(self, governance):
        nc = governance.non_compliant_controls()
        assert len(nc) == 1
        assert nc[0].control_id == "ctrl-002"

    def test_controls_needing_evidence(self, governance):
        # ctrl-002 (NON_COMPLIANT) doesn't require evidence per logic
        # ctrl-003 (UNDER_REVIEW, no evidence_path) does
        needing = governance.controls_needing_evidence()
        assert any(c.control_id == "ctrl-003" for c in needing)

    def test_compliance_score(self, governance):
        # 1 compliant out of 3 total = 33.33%
        score = governance.compliance_score()
        assert score == pytest.approx(33.33, abs=0.1)

    def test_pending_reviews(self, governance):
        pending = governance.pending_reviews()
        assert len(pending) == 1
        assert pending[0].review_id == "rev-001"

    def test_complete_review_approve(self, governance):
        result = governance.complete_review("rev-001", approve=True)
        assert result is True
        assert len(governance.pending_reviews()) == 0

    def test_complete_review_revoke(self, governance):
        result = governance.complete_review("rev-001", approve=False)
        assert result is True

    def test_complete_nonexistent_review_fails(self, governance):
        assert governance.complete_review("nonexistent", approve=True) is False

    def test_governance_summary_structure(self, governance):
        summary = governance.governance_summary()
        assert "active_rbac_assignments" in summary
        assert "compliance_score_pct" in summary
        assert "pending_access_reviews" in summary

    def test_governance_summary_values(self, governance):
        summary = governance.governance_summary()
        assert summary["active_rbac_assignments"] == 3
        assert summary["admin_assignments"] == 1
        assert summary["audit_events"] == 4
        assert summary["privileged_events"] == 2
        assert summary["total_controls"] == 3
        assert summary["compliant_controls"] == 1
        assert summary["pending_access_reviews"] == 1
