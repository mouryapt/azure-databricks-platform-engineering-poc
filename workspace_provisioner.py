"""Workspace provisioner — Databricks workspace lifecycle, cluster policies, VNET config."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class WorkspaceState(Enum):
    PLANNED = "planned"
    PROVISIONING = "provisioning"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DECOMMISSIONED = "decommissioned"


class NetworkingMode(Enum):
    PUBLIC = "public"
    VNET_INJECTED = "vnet_injected"
    PRIVATE_LINK = "private_link"


class ClusterTier(Enum):
    STANDARD = "standard"
    PREMIUM = "premium"


class InstancePoolState(Enum):
    ACTIVE = "active"
    DELETED = "deleted"


class PolicyType(Enum):
    CLUSTER = "cluster"
    JOB_COMPUTE = "job_compute"
    ALL_PURPOSE = "all_purpose"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class VnetConfig:
    vnet_id: str
    private_subnet_name: str
    public_subnet_name: str
    private_endpoint_enabled: bool = False
    nat_gateway_enabled: bool = False

    def is_fully_private(self) -> bool:
        return self.private_endpoint_enabled and not self.nat_gateway_enabled


@dataclass
class ClusterPolicy:
    policy_name: str
    policy_type: PolicyType
    max_dbu_hour: Optional[float] = None
    auto_termination_minutes: int = 120
    allowed_instance_types: list[str] = field(default_factory=list)
    spot_bid_max_price: Optional[float] = None
    tags: dict[str, str] = field(default_factory=dict)

    def enforces_auto_termination(self) -> bool:
        return self.auto_termination_minutes > 0

    def allows_instance_type(self, instance_type: str) -> bool:
        if not self.allowed_instance_types:
            return True
        return instance_type in self.allowed_instance_types

    def has_cost_controls(self) -> bool:
        return self.max_dbu_hour is not None or self.spot_bid_max_price is not None


@dataclass
class InstancePool:
    pool_name: str
    min_idle_instances: int
    max_capacity: int
    instance_type: str
    state: InstancePoolState = InstancePoolState.ACTIVE
    spot_enabled: bool = False
    preloaded_spark_version: Optional[str] = None

    def is_active(self) -> bool:
        return self.state == InstancePoolState.ACTIVE

    def idle_capacity_pct(self, current_idle: int) -> float:
        if self.max_capacity == 0:
            return 0.0
        return round((current_idle / self.max_capacity) * 100, 2)


@dataclass
class WorkspaceConfig:
    workspace_name: str
    tier: ClusterTier
    region: str
    networking: NetworkingMode
    vnet_config: Optional[VnetConfig] = None
    unity_catalog_enabled: bool = False
    state: WorkspaceState = WorkspaceState.PLANNED
    cluster_policies: list[ClusterPolicy] = field(default_factory=list)
    instance_pools: list[InstancePool] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)

    def add_cluster_policy(self, policy: ClusterPolicy) -> None:
        self.cluster_policies.append(policy)

    def add_instance_pool(self, pool: InstancePool) -> None:
        self.instance_pools.append(pool)

    def is_active(self) -> bool:
        return self.state == WorkspaceState.ACTIVE

    def has_private_networking(self) -> bool:
        return self.networking in (NetworkingMode.VNET_INJECTED, NetworkingMode.PRIVATE_LINK)

    def active_pools(self) -> list[InstancePool]:
        return [p for p in self.instance_pools if p.is_active()]

    def policies_with_auto_termination(self) -> list[ClusterPolicy]:
        return [p for p in self.cluster_policies if p.enforces_auto_termination()]

    def workspace_summary(self) -> dict:
        return {
            "workspace_name": self.workspace_name,
            "tier": self.tier.value,
            "region": self.region,
            "networking": self.networking.value,
            "state": self.state.value,
            "unity_catalog_enabled": self.unity_catalog_enabled,
            "cluster_policies": len(self.cluster_policies),
            "instance_pools": len(self.active_pools()),
            "private_networking": self.has_private_networking(),
        }


# ---------------------------------------------------------------------------
# WorkspaceProvisioner
# ---------------------------------------------------------------------------

class WorkspaceProvisioner:
    """Manages the lifecycle of Databricks workspace infrastructure."""

    def __init__(self, subscription_id: str) -> None:
        self.subscription_id = subscription_id
        self._workspaces: dict[str, WorkspaceConfig] = {}

    # --- Registration ---

    def register_workspace(self, workspace: WorkspaceConfig) -> None:
        self._workspaces[workspace.workspace_name] = workspace

    def get_workspace(self, workspace_name: str) -> Optional[WorkspaceConfig]:
        return self._workspaces.get(workspace_name)

    # --- Lifecycle management ---

    def activate_workspace(self, workspace_name: str) -> bool:
        ws = self.get_workspace(workspace_name)
        if ws is None:
            return False
        if ws.state == WorkspaceState.PROVISIONING:
            ws.state = WorkspaceState.ACTIVE
            return True
        return False

    def suspend_workspace(self, workspace_name: str) -> bool:
        ws = self.get_workspace(workspace_name)
        if ws is None:
            return False
        if ws.state == WorkspaceState.ACTIVE:
            ws.state = WorkspaceState.SUSPENDED
            return True
        return False

    def decommission_workspace(self, workspace_name: str) -> bool:
        ws = self.get_workspace(workspace_name)
        if ws is None:
            return False
        if ws.state in (WorkspaceState.ACTIVE, WorkspaceState.SUSPENDED):
            ws.state = WorkspaceState.DECOMMISSIONED
            return True
        return False

    # --- Queries ---

    def active_workspaces(self) -> list[WorkspaceConfig]:
        return [w for w in self._workspaces.values() if w.is_active()]

    def workspaces_without_private_networking(self) -> list[WorkspaceConfig]:
        return [w for w in self._workspaces.values()
                if w.is_active() and not w.has_private_networking()]

    def workspaces_missing_auto_termination(self) -> list[WorkspaceConfig]:
        """Return active workspaces that have policies without auto-termination."""
        result = []
        for ws in self._workspaces.values():
            if not ws.is_active():
                continue
            if any(not p.enforces_auto_termination() for p in ws.cluster_policies):
                result.append(ws)
        return result

    def all_cluster_policies(self) -> list[ClusterPolicy]:
        policies = []
        for ws in self._workspaces.values():
            policies.extend(ws.cluster_policies)
        return policies

    def provisioner_summary(self) -> dict:
        workspaces = list(self._workspaces.values())
        return {
            "subscription_id": self.subscription_id,
            "total_workspaces": len(workspaces),
            "active_workspaces": len(self.active_workspaces()),
            "private_networking_workspaces": sum(
                1 for w in workspaces if w.has_private_networking()
            ),
            "unity_catalog_workspaces": sum(
                1 for w in workspaces if w.unity_catalog_enabled
            ),
            "total_cluster_policies": len(self.all_cluster_policies()),
        }
