"""Platform resilience — health monitoring, auto-scaling, incident detection, SLA tracking."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class HealthStatus(Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class IncidentSeverity(Enum):
    P1 = "p1"  # Critical — platform down
    P2 = "p2"  # High — major feature degraded
    P3 = "p3"  # Medium — minor impact
    P4 = "p4"  # Low — informational


class IncidentStatus(Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    MITIGATED = "mitigated"
    RESOLVED = "resolved"


class ScalingDirection(Enum):
    SCALE_OUT = "scale_out"
    SCALE_IN = "scale_in"
    NO_CHANGE = "no_change"


class AlertSeverity(Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class HealthMetric:
    metric_name: str
    current_value: float
    warning_threshold: float
    critical_threshold: float
    unit: str = ""

    def health_status(self) -> HealthStatus:
        if self.current_value >= self.critical_threshold:
            return HealthStatus.CRITICAL
        if self.current_value >= self.warning_threshold:
            return HealthStatus.DEGRADED
        return HealthStatus.HEALTHY

    def is_healthy(self) -> bool:
        return self.health_status() == HealthStatus.HEALTHY

    def breach_pct(self) -> float:
        if self.critical_threshold == 0:
            return 0.0
        return round((self.current_value / self.critical_threshold) * 100, 2)


@dataclass
class AutoScalingPolicy:
    policy_name: str
    min_workers: int
    max_workers: int
    scale_out_cpu_threshold_pct: float = 80.0
    scale_in_cpu_threshold_pct: float = 20.0
    scale_out_step: int = 2
    scale_in_step: int = 1
    cooldown_minutes: int = 10

    def scaling_decision(self, current_cpu_pct: float) -> ScalingDirection:
        if current_cpu_pct >= self.scale_out_cpu_threshold_pct:
            return ScalingDirection.SCALE_OUT
        if current_cpu_pct <= self.scale_in_cpu_threshold_pct:
            return ScalingDirection.SCALE_IN
        return ScalingDirection.NO_CHANGE

    def clamp_workers(self, target: int) -> int:
        return max(self.min_workers, min(self.max_workers, target))

    def compute_target_workers(self, current_workers: int, current_cpu_pct: float) -> int:
        decision = self.scaling_decision(current_cpu_pct)
        if decision == ScalingDirection.SCALE_OUT:
            return self.clamp_workers(current_workers + self.scale_out_step)
        if decision == ScalingDirection.SCALE_IN:
            return self.clamp_workers(current_workers - self.scale_in_step)
        return current_workers


@dataclass
class Incident:
    incident_id: str
    title: str
    severity: IncidentSeverity
    affected_workspace: str
    status: IncidentStatus = IncidentStatus.OPEN
    opened_epoch: int = 0
    resolved_epoch: Optional[int] = None
    resolution_notes: Optional[str] = None

    def resolve(self, resolved_epoch: int, notes: str) -> None:
        self.status = IncidentStatus.RESOLVED
        self.resolved_epoch = resolved_epoch
        self.resolution_notes = notes

    def mitigate(self) -> None:
        self.status = IncidentStatus.MITIGATED

    def is_open(self) -> bool:
        return self.status in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING)

    def duration_seconds(self) -> Optional[int]:
        if self.resolved_epoch is None:
            return None
        return self.resolved_epoch - self.opened_epoch

    def is_p1_or_p2(self) -> bool:
        return self.severity in (IncidentSeverity.P1, IncidentSeverity.P2)


@dataclass
class SlaConfig:
    sla_name: str
    target_uptime_pct: float  # e.g. 99.9
    max_incident_duration_seconds: int
    measurement_window_days: int = 30

    def is_met(self, actual_uptime_pct: float) -> bool:
        return actual_uptime_pct >= self.target_uptime_pct

    def budget_seconds(self) -> float:
        total_seconds = self.measurement_window_days * 86400
        return total_seconds * (1 - self.target_uptime_pct / 100)


@dataclass
class Alert:
    alert_id: str
    alert_name: str
    severity: AlertSeverity
    workspace_name: str
    metric_name: str
    current_value: float
    threshold: float
    acknowledged: bool = False

    def acknowledge(self) -> None:
        self.acknowledged = True

    def is_actionable(self) -> bool:
        return not self.acknowledged and self.severity in (
            AlertSeverity.WARNING, AlertSeverity.CRITICAL
        )


# ---------------------------------------------------------------------------
# PlatformResilience
# ---------------------------------------------------------------------------

class PlatformResilience:
    """Monitors platform health, manages auto-scaling, and tracks incidents and SLAs."""

    def __init__(self, platform_name: str) -> None:
        self.platform_name = platform_name
        self._health_metrics: dict[str, HealthMetric] = {}
        self._scaling_policies: dict[str, AutoScalingPolicy] = {}
        self._incidents: list[Incident] = []
        self._sla_configs: dict[str, SlaConfig] = {}
        self._alerts: list[Alert] = []

    # --- Health metrics ---

    def record_metric(self, metric: HealthMetric) -> None:
        self._health_metrics[metric.metric_name] = metric

    def get_metric(self, metric_name: str) -> Optional[HealthMetric]:
        return self._health_metrics.get(metric_name)

    def unhealthy_metrics(self) -> list[HealthMetric]:
        return [m for m in self._health_metrics.values() if not m.is_healthy()]

    def critical_metrics(self) -> list[HealthMetric]:
        return [m for m in self._health_metrics.values()
                if m.health_status() == HealthStatus.CRITICAL]

    def platform_health(self) -> HealthStatus:
        if any(m.health_status() == HealthStatus.CRITICAL
               for m in self._health_metrics.values()):
            return HealthStatus.CRITICAL
        if any(m.health_status() == HealthStatus.DEGRADED
               for m in self._health_metrics.values()):
            return HealthStatus.DEGRADED
        if not self._health_metrics:
            return HealthStatus.UNKNOWN
        return HealthStatus.HEALTHY

    # --- Auto-scaling ---

    def register_scaling_policy(self, policy: AutoScalingPolicy) -> None:
        self._scaling_policies[policy.policy_name] = policy

    def get_scaling_policy(self, policy_name: str) -> Optional[AutoScalingPolicy]:
        return self._scaling_policies.get(policy_name)

    def recommend_scale(
        self, policy_name: str, current_workers: int, current_cpu_pct: float
    ) -> Optional[int]:
        policy = self.get_scaling_policy(policy_name)
        if policy is None:
            return None
        return policy.compute_target_workers(current_workers, current_cpu_pct)

    # --- Incidents ---

    def open_incident(self, incident: Incident) -> None:
        self._incidents.append(incident)

    def resolve_incident(self, incident_id: str, resolved_epoch: int, notes: str) -> bool:
        for inc in self._incidents:
            if inc.incident_id == incident_id and inc.is_open():
                inc.resolve(resolved_epoch, notes)
                return True
        return False

    def open_incidents(self) -> list[Incident]:
        return [i for i in self._incidents if i.is_open()]

    def high_severity_incidents(self) -> list[Incident]:
        return [i for i in self._incidents if i.is_p1_or_p2()]

    def mean_time_to_resolve_seconds(self) -> Optional[float]:
        resolved = [i for i in self._incidents
                    if i.status == IncidentStatus.RESOLVED and i.duration_seconds() is not None]
        if not resolved:
            return None
        return sum(i.duration_seconds() for i in resolved) / len(resolved)  # type: ignore[arg-type]

    # --- SLA ---

    def register_sla(self, sla: SlaConfig) -> None:
        self._sla_configs[sla.sla_name] = sla

    def get_sla(self, sla_name: str) -> Optional[SlaConfig]:
        return self._sla_configs.get(sla_name)

    def check_sla(self, sla_name: str, actual_uptime_pct: float) -> Optional[bool]:
        sla = self.get_sla(sla_name)
        if sla is None:
            return None
        return sla.is_met(actual_uptime_pct)

    # --- Alerts ---

    def raise_alert(self, alert: Alert) -> None:
        self._alerts.append(alert)

    def acknowledge_alert(self, alert_id: str) -> bool:
        for a in self._alerts:
            if a.alert_id == alert_id and not a.acknowledged:
                a.acknowledge()
                return True
        return False

    def actionable_alerts(self) -> list[Alert]:
        return [a for a in self._alerts if a.is_actionable()]

    def critical_alerts(self) -> list[Alert]:
        return [a for a in self._alerts
                if a.severity == AlertSeverity.CRITICAL and not a.acknowledged]

    # --- Summary ---

    def resilience_summary(self) -> dict:
        return {
            "platform_name": self.platform_name,
            "platform_health": self.platform_health().value,
            "total_metrics": len(self._health_metrics),
            "unhealthy_metrics": len(self.unhealthy_metrics()),
            "critical_metrics": len(self.critical_metrics()),
            "open_incidents": len(self.open_incidents()),
            "high_severity_incidents": len(self.high_severity_incidents()),
            "mean_ttr_seconds": self.mean_time_to_resolve_seconds(),
            "actionable_alerts": len(self.actionable_alerts()),
            "scaling_policies": len(self._scaling_policies),
        }
