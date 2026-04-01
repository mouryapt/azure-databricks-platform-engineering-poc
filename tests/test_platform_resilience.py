"""Tests for PlatformResilience — health monitoring, auto-scaling, incidents, SLA, alerts."""

import pytest
from platform_resilience import (
    PlatformResilience, HealthMetric, AutoScalingPolicy, Incident, SlaConfig, Alert,
    HealthStatus, IncidentSeverity, IncidentStatus, ScalingDirection, AlertSeverity
)


@pytest.fixture
def resilience():
    r = PlatformResilience("fintech-dbx-platform")

    r.record_metric(HealthMetric("cpu_pct", 45.0, 70.0, 90.0, unit="%"))
    r.record_metric(HealthMetric("memory_pct", 80.0, 75.0, 95.0, unit="%"))
    r.record_metric(HealthMetric("storage_pct", 50.0, 80.0, 95.0, unit="%"))

    r.register_scaling_policy(AutoScalingPolicy(
        "default-scaling", min_workers=2, max_workers=20,
        scale_out_cpu_threshold_pct=80.0, scale_in_cpu_threshold_pct=20.0,
        scale_out_step=2, scale_in_step=1
    ))

    r.open_incident(Incident(
        "inc-001", "Cluster startup failure", IncidentSeverity.P2,
        "dbx-prod", status=IncidentStatus.OPEN, opened_epoch=1000
    ))
    r.open_incident(Incident(
        "inc-002", "Job SLA breach", IncidentSeverity.P3,
        "dbx-prod", status=IncidentStatus.RESOLVED,
        opened_epoch=2000, resolved_epoch=2500,
        resolution_notes="Increased cluster size"
    ))
    r.open_incident(Incident(
        "inc-003", "Storage quota warning", IncidentSeverity.P4,
        "dbx-dev", status=IncidentStatus.RESOLVED,
        opened_epoch=3000, resolved_epoch=3100,
        resolution_notes="Deleted old checkpoints"
    ))

    r.register_sla(SlaConfig("platform-uptime", 99.7, 3600, 30))

    r.raise_alert(Alert("alt-001", "High memory usage", AlertSeverity.WARNING,
                        "dbx-prod", "memory_pct", 80.0, 75.0))
    r.raise_alert(Alert("alt-002", "Storage approaching limit", AlertSeverity.INFO,
                        "dbx-prod", "storage_pct", 50.0, 80.0))
    r.raise_alert(Alert("alt-003", "Cluster CPU critical", AlertSeverity.CRITICAL,
                        "dbx-prod", "cpu_pct", 92.0, 90.0))

    return r


# --- HealthMetric ---

class TestHealthMetric:
    def test_healthy_below_warning(self):
        m = HealthMetric("cpu", 40.0, 70.0, 90.0)
        assert m.health_status() == HealthStatus.HEALTHY

    def test_degraded_between_warning_and_critical(self):
        m = HealthMetric("cpu", 75.0, 70.0, 90.0)
        assert m.health_status() == HealthStatus.DEGRADED

    def test_critical_at_or_above_critical_threshold(self):
        m = HealthMetric("cpu", 90.0, 70.0, 90.0)
        assert m.health_status() == HealthStatus.CRITICAL

    def test_is_healthy_true(self):
        m = HealthMetric("cpu", 40.0, 70.0, 90.0)
        assert m.is_healthy() is True

    def test_is_healthy_false_degraded(self):
        m = HealthMetric("cpu", 75.0, 70.0, 90.0)
        assert m.is_healthy() is False

    def test_breach_pct(self):
        m = HealthMetric("cpu", 45.0, 70.0, 90.0)
        assert m.breach_pct() == pytest.approx(50.0)

    def test_breach_pct_zero_critical_threshold(self):
        m = HealthMetric("cpu", 0.0, 0.0, 0.0)
        assert m.breach_pct() == 0.0


# --- AutoScalingPolicy ---

class TestAutoScalingPolicy:
    def test_scale_out_decision_high_cpu(self):
        p = AutoScalingPolicy("p", 2, 20, scale_out_cpu_threshold_pct=80.0)
        assert p.scaling_decision(85.0) == ScalingDirection.SCALE_OUT

    def test_scale_in_decision_low_cpu(self):
        p = AutoScalingPolicy("p", 2, 20, scale_in_cpu_threshold_pct=20.0)
        assert p.scaling_decision(15.0) == ScalingDirection.SCALE_IN

    def test_no_change_mid_cpu(self):
        p = AutoScalingPolicy("p", 2, 20,
                              scale_out_cpu_threshold_pct=80.0,
                              scale_in_cpu_threshold_pct=20.0)
        assert p.scaling_decision(50.0) == ScalingDirection.NO_CHANGE

    def test_clamp_workers_max(self):
        p = AutoScalingPolicy("p", 2, 10)
        assert p.clamp_workers(15) == 10

    def test_clamp_workers_min(self):
        p = AutoScalingPolicy("p", 2, 10)
        assert p.clamp_workers(0) == 2

    def test_compute_target_scale_out(self):
        p = AutoScalingPolicy("p", 2, 20, scale_out_cpu_threshold_pct=80.0,
                              scale_out_step=2)
        assert p.compute_target_workers(8, 85.0) == 10

    def test_compute_target_scale_in(self):
        p = AutoScalingPolicy("p", 2, 20, scale_in_cpu_threshold_pct=20.0,
                              scale_in_step=1)
        assert p.compute_target_workers(8, 10.0) == 7

    def test_compute_target_no_change(self):
        p = AutoScalingPolicy("p", 2, 20)
        assert p.compute_target_workers(8, 50.0) == 8

    def test_compute_target_clamps_at_max(self):
        p = AutoScalingPolicy("p", 2, 10, scale_out_cpu_threshold_pct=80.0,
                              scale_out_step=5)
        assert p.compute_target_workers(8, 85.0) == 10

    def test_compute_target_clamps_at_min(self):
        p = AutoScalingPolicy("p", 2, 20, scale_in_cpu_threshold_pct=20.0,
                              scale_in_step=5)
        assert p.compute_target_workers(3, 10.0) == 2


# --- Incident ---

class TestIncident:
    def test_open_incident_is_open(self):
        i = Incident("i", "test", IncidentSeverity.P3, "ws", status=IncidentStatus.OPEN)
        assert i.is_open() is True

    def test_resolved_not_open(self):
        i = Incident("i", "test", IncidentSeverity.P3, "ws", status=IncidentStatus.RESOLVED)
        assert i.is_open() is False

    def test_resolve_incident(self):
        i = Incident("i", "test", IncidentSeverity.P2, "ws",
                     status=IncidentStatus.OPEN, opened_epoch=1000)
        i.resolve(2000, "fixed")
        assert i.status == IncidentStatus.RESOLVED
        assert i.duration_seconds() == 1000

    def test_mitigate_incident(self):
        i = Incident("i", "test", IncidentSeverity.P1, "ws")
        i.mitigate()
        assert i.status == IncidentStatus.MITIGATED

    def test_duration_none_when_not_resolved(self):
        i = Incident("i", "test", IncidentSeverity.P3, "ws", opened_epoch=1000)
        assert i.duration_seconds() is None

    def test_p1_is_high_severity(self):
        i = Incident("i", "test", IncidentSeverity.P1, "ws")
        assert i.is_p1_or_p2() is True

    def test_p3_not_high_severity(self):
        i = Incident("i", "test", IncidentSeverity.P3, "ws")
        assert i.is_p1_or_p2() is False


# --- SlaConfig ---

class TestSlaConfig:
    def test_sla_met(self):
        sla = SlaConfig("uptime", 99.7, 3600, 30)
        assert sla.is_met(99.9) is True

    def test_sla_not_met(self):
        sla = SlaConfig("uptime", 99.7, 3600, 30)
        assert sla.is_met(99.5) is False

    def test_budget_seconds(self):
        # 30 days * 86400 * (1 - 0.997) = 7776 seconds
        sla = SlaConfig("uptime", 99.7, 3600, 30)
        assert sla.budget_seconds() == pytest.approx(7776.0, rel=0.01)


# --- Alert ---

class TestAlert:
    def test_warning_alert_is_actionable(self):
        a = Alert("a", "n", AlertSeverity.WARNING, "ws", "cpu", 80.0, 70.0)
        assert a.is_actionable() is True

    def test_info_alert_not_actionable(self):
        a = Alert("a", "n", AlertSeverity.INFO, "ws", "cpu", 50.0, 80.0)
        assert a.is_actionable() is False

    def test_acknowledged_alert_not_actionable(self):
        a = Alert("a", "n", AlertSeverity.CRITICAL, "ws", "cpu", 95.0, 90.0,
                  acknowledged=True)
        assert a.is_actionable() is False

    def test_acknowledge(self):
        a = Alert("a", "n", AlertSeverity.WARNING, "ws", "cpu", 80.0, 70.0)
        a.acknowledge()
        assert a.acknowledged is True


# --- PlatformResilience ---

class TestPlatformResilience:
    def test_unhealthy_metrics(self, resilience):
        # memory_pct=80.0 > warning=75.0 → DEGRADED → unhealthy
        unhealthy = resilience.unhealthy_metrics()
        names = [m.metric_name for m in unhealthy]
        assert "memory_pct" in names
        assert "cpu_pct" not in names

    def test_critical_metrics(self, resilience):
        # No metric is at critical threshold in fixture
        assert len(resilience.critical_metrics()) == 0

    def test_platform_health_degraded(self, resilience):
        # memory is DEGRADED, nothing CRITICAL → DEGRADED
        assert resilience.platform_health() == HealthStatus.DEGRADED

    def test_platform_health_critical_when_any_critical(self):
        r = PlatformResilience("test")
        r.record_metric(HealthMetric("cpu", 91.0, 70.0, 90.0))
        assert r.platform_health() == HealthStatus.CRITICAL

    def test_platform_health_unknown_when_no_metrics(self):
        r = PlatformResilience("empty")
        assert r.platform_health() == HealthStatus.UNKNOWN

    def test_platform_health_healthy(self):
        r = PlatformResilience("healthy")
        r.record_metric(HealthMetric("cpu", 40.0, 70.0, 90.0))
        assert r.platform_health() == HealthStatus.HEALTHY

    def test_recommend_scale_out(self, resilience):
        target = resilience.recommend_scale("default-scaling", 8, 85.0)
        assert target == 10

    def test_recommend_scale_nonexistent_policy(self, resilience):
        assert resilience.recommend_scale("nonexistent", 8, 85.0) is None

    def test_open_incidents(self, resilience):
        open_inc = resilience.open_incidents()
        assert len(open_inc) == 1
        assert open_inc[0].incident_id == "inc-001"

    def test_high_severity_incidents(self, resilience):
        high = resilience.high_severity_incidents()
        # inc-001 is P2, inc-002 is P3, inc-003 is P4
        assert len(high) == 1
        assert high[0].incident_id == "inc-001"

    def test_mean_time_to_resolve(self, resilience):
        # inc-002: 2500-2000=500s, inc-003: 3100-3000=100s → mean=300s
        mttr = resilience.mean_time_to_resolve_seconds()
        assert mttr == pytest.approx(300.0)

    def test_mttr_none_when_no_resolved(self):
        r = PlatformResilience("test")
        r.open_incident(Incident("i", "test", IncidentSeverity.P1, "ws"))
        assert r.mean_time_to_resolve_seconds() is None

    def test_resolve_incident_success(self, resilience):
        result = resilience.resolve_incident("inc-001", 5000, "cluster restarted")
        assert result is True
        assert len(resilience.open_incidents()) == 0

    def test_resolve_nonexistent_fails(self, resilience):
        assert resilience.resolve_incident("nonexistent", 5000, "n/a") is False

    def test_check_sla_met(self, resilience):
        assert resilience.check_sla("platform-uptime", 99.8) is True

    def test_check_sla_not_met(self, resilience):
        assert resilience.check_sla("platform-uptime", 99.5) is False

    def test_check_nonexistent_sla(self, resilience):
        assert resilience.check_sla("nonexistent", 99.9) is None

    def test_actionable_alerts(self, resilience):
        # alt-001 (WARNING), alt-003 (CRITICAL) are actionable; alt-002 (INFO) is not
        actionable = resilience.actionable_alerts()
        ids = [a.alert_id for a in actionable]
        assert "alt-001" in ids
        assert "alt-003" in ids
        assert "alt-002" not in ids

    def test_critical_alerts(self, resilience):
        critical = resilience.critical_alerts()
        assert len(critical) == 1
        assert critical[0].alert_id == "alt-003"

    def test_acknowledge_alert(self, resilience):
        result = resilience.acknowledge_alert("alt-001")
        assert result is True
        actionable = resilience.actionable_alerts()
        assert not any(a.alert_id == "alt-001" for a in actionable)

    def test_acknowledge_nonexistent_fails(self, resilience):
        assert resilience.acknowledge_alert("nonexistent") is False

    def test_resilience_summary_structure(self, resilience):
        summary = resilience.resilience_summary()
        assert "platform_health" in summary
        assert "open_incidents" in summary
        assert "actionable_alerts" in summary
        assert "mean_ttr_seconds" in summary

    def test_resilience_summary_values(self, resilience):
        summary = resilience.resilience_summary()
        assert summary["total_metrics"] == 3
        assert summary["unhealthy_metrics"] == 1
        assert summary["open_incidents"] == 1
        assert summary["high_severity_incidents"] == 1
        assert summary["scaling_policies"] == 1
