"""Tests for WorkspaceProvisioner — workspace lifecycle, cluster policies, instance pools."""

import pytest
from workspace_provisioner import (
    WorkspaceProvisioner, WorkspaceConfig, ClusterPolicy, InstancePool,
    VnetConfig, WorkspaceState, NetworkingMode, ClusterTier,
    InstancePoolState, PolicyType
)


@pytest.fixture
def provisioner():
    p = WorkspaceProvisioner("sub-fintech-001")

    ws_active = WorkspaceConfig(
        "dbx-prod", ClusterTier.PREMIUM, "uksouth",
        NetworkingMode.VNET_INJECTED,
        vnet_config=VnetConfig("vnet-prod", "private-subnet", "public-subnet",
                               private_endpoint_enabled=True),
        unity_catalog_enabled=True,
        state=WorkspaceState.ACTIVE,
    )
    ws_active.add_cluster_policy(ClusterPolicy(
        "all-purpose-policy", PolicyType.ALL_PURPOSE,
        max_dbu_hour=10.0, auto_termination_minutes=120,
        allowed_instance_types=["Standard_DS3_v2", "Standard_DS4_v2"],
        spot_bid_max_price=0.5,
    ))
    ws_active.add_cluster_policy(ClusterPolicy(
        "job-policy", PolicyType.JOB_COMPUTE,
        auto_termination_minutes=60,
    ))
    ws_active.add_instance_pool(InstancePool(
        "default-pool", min_idle_instances=2, max_capacity=20,
        instance_type="Standard_DS3_v2", state=InstancePoolState.ACTIVE,
        spot_enabled=True, preloaded_spark_version="13.3.x-scala2.12",
    ))
    p.register_workspace(ws_active)

    ws_dev = WorkspaceConfig(
        "dbx-dev", ClusterTier.STANDARD, "uksouth",
        NetworkingMode.PUBLIC,
        state=WorkspaceState.ACTIVE,
    )
    ws_dev.add_cluster_policy(ClusterPolicy(
        "dev-policy", PolicyType.ALL_PURPOSE,
        auto_termination_minutes=30,
    ))
    p.register_workspace(ws_dev)

    ws_planned = WorkspaceConfig(
        "dbx-staging", ClusterTier.PREMIUM, "uksouth",
        NetworkingMode.VNET_INJECTED,
        state=WorkspaceState.PROVISIONING,
    )
    p.register_workspace(ws_planned)

    return p


# --- VnetConfig ---

class TestVnetConfig:
    def test_fully_private_when_private_endpoint_no_nat(self):
        v = VnetConfig("vnet", "priv", "pub", private_endpoint_enabled=True, nat_gateway_enabled=False)
        assert v.is_fully_private() is True

    def test_not_fully_private_with_nat(self):
        v = VnetConfig("vnet", "priv", "pub", private_endpoint_enabled=True, nat_gateway_enabled=True)
        assert v.is_fully_private() is False

    def test_not_fully_private_without_private_endpoint(self):
        v = VnetConfig("vnet", "priv", "pub", private_endpoint_enabled=False)
        assert v.is_fully_private() is False


# --- ClusterPolicy ---

class TestClusterPolicy:
    def test_enforces_auto_termination_positive_minutes(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE, auto_termination_minutes=60)
        assert p.enforces_auto_termination() is True

    def test_no_auto_termination_when_zero(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE, auto_termination_minutes=0)
        assert p.enforces_auto_termination() is False

    def test_allows_instance_type_in_list(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE,
                          allowed_instance_types=["Standard_DS3_v2"])
        assert p.allows_instance_type("Standard_DS3_v2") is True

    def test_disallows_instance_type_not_in_list(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE,
                          allowed_instance_types=["Standard_DS3_v2"])
        assert p.allows_instance_type("Standard_DS5_v2") is False

    def test_allows_any_instance_type_when_list_empty(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE, allowed_instance_types=[])
        assert p.allows_instance_type("Standard_F8s_v2") is True

    def test_has_cost_controls_with_dbu_limit(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE, max_dbu_hour=10.0)
        assert p.has_cost_controls() is True

    def test_has_cost_controls_with_spot_price(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE, spot_bid_max_price=0.3)
        assert p.has_cost_controls() is True

    def test_no_cost_controls_when_none(self):
        p = ClusterPolicy("p", PolicyType.ALL_PURPOSE)
        assert p.has_cost_controls() is False


# --- InstancePool ---

class TestInstancePool:
    def test_is_active(self):
        pool = InstancePool("p", 2, 20, "Standard_DS3_v2", state=InstancePoolState.ACTIVE)
        assert pool.is_active() is True

    def test_deleted_pool_not_active(self):
        pool = InstancePool("p", 2, 20, "Standard_DS3_v2", state=InstancePoolState.DELETED)
        assert pool.is_active() is False

    def test_idle_capacity_pct(self):
        pool = InstancePool("p", 2, 20, "Standard_DS3_v2")
        assert pool.idle_capacity_pct(10) == pytest.approx(50.0)

    def test_idle_capacity_pct_zero_max(self):
        pool = InstancePool("p", 0, 0, "Standard_DS3_v2")
        assert pool.idle_capacity_pct(0) == 0.0


# --- WorkspaceConfig ---

class TestWorkspaceConfig:
    def test_is_active(self, provisioner):
        ws = provisioner.get_workspace("dbx-prod")
        assert ws.is_active() is True

    def test_provisioning_not_active(self, provisioner):
        ws = provisioner.get_workspace("dbx-staging")
        assert ws.is_active() is False

    def test_has_private_networking_vnet(self, provisioner):
        ws = provisioner.get_workspace("dbx-prod")
        assert ws.has_private_networking() is True

    def test_no_private_networking_public(self, provisioner):
        ws = provisioner.get_workspace("dbx-dev")
        assert ws.has_private_networking() is False

    def test_active_pools(self, provisioner):
        ws = provisioner.get_workspace("dbx-prod")
        assert len(ws.active_pools()) == 1

    def test_policies_with_auto_termination(self, provisioner):
        ws = provisioner.get_workspace("dbx-prod")
        # Both policies have auto_termination_minutes > 0
        assert len(ws.policies_with_auto_termination()) == 2

    def test_workspace_summary_structure(self, provisioner):
        ws = provisioner.get_workspace("dbx-prod")
        summary = ws.workspace_summary()
        assert "workspace_name" in summary
        assert "networking" in summary
        assert "unity_catalog_enabled" in summary
        assert summary["unity_catalog_enabled"] is True

    def test_workspace_summary_policy_count(self, provisioner):
        ws = provisioner.get_workspace("dbx-prod")
        summary = ws.workspace_summary()
        assert summary["cluster_policies"] == 2


# --- WorkspaceProvisioner ---

class TestWorkspaceProvisioner:
    def test_get_workspace(self, provisioner):
        ws = provisioner.get_workspace("dbx-prod")
        assert ws is not None

    def test_get_nonexistent_workspace(self, provisioner):
        assert provisioner.get_workspace("nonexistent") is None

    def test_active_workspaces(self, provisioner):
        active = provisioner.active_workspaces()
        assert len(active) == 2  # dbx-prod and dbx-dev (dbx-staging is PROVISIONING)

    def test_activate_provisioning_workspace(self, provisioner):
        result = provisioner.activate_workspace("dbx-staging")
        assert result is True
        assert provisioner.get_workspace("dbx-staging").state == WorkspaceState.ACTIVE

    def test_activate_already_active_fails(self, provisioner):
        result = provisioner.activate_workspace("dbx-prod")
        assert result is False

    def test_activate_nonexistent_fails(self, provisioner):
        assert provisioner.activate_workspace("nonexistent") is False

    def test_suspend_active_workspace(self, provisioner):
        result = provisioner.suspend_workspace("dbx-prod")
        assert result is True
        assert provisioner.get_workspace("dbx-prod").state == WorkspaceState.SUSPENDED

    def test_suspend_nonactive_fails(self, provisioner):
        assert provisioner.suspend_workspace("dbx-staging") is False

    def test_decommission_active_workspace(self, provisioner):
        result = provisioner.decommission_workspace("dbx-dev")
        assert result is True
        assert provisioner.get_workspace("dbx-dev").state == WorkspaceState.DECOMMISSIONED

    def test_decommission_nonexistent_fails(self, provisioner):
        assert provisioner.decommission_workspace("nonexistent") is False

    def test_workspaces_without_private_networking(self, provisioner):
        public_ws = provisioner.workspaces_without_private_networking()
        names = [w.workspace_name for w in public_ws]
        assert "dbx-dev" in names
        assert "dbx-prod" not in names

    def test_all_cluster_policies(self, provisioner):
        all_policies = provisioner.all_cluster_policies()
        assert len(all_policies) == 3  # 2 in prod, 1 in dev

    def test_provisioner_summary_structure(self, provisioner):
        summary = provisioner.provisioner_summary()
        assert "total_workspaces" in summary
        assert "active_workspaces" in summary
        assert "private_networking_workspaces" in summary
        assert "unity_catalog_workspaces" in summary
        assert "total_cluster_policies" in summary

    def test_provisioner_summary_values(self, provisioner):
        summary = provisioner.provisioner_summary()
        assert summary["total_workspaces"] == 3
        assert summary["active_workspaces"] == 2
        assert summary["private_networking_workspaces"] == 2  # dbx-prod and dbx-staging both VNET_INJECTED
        assert summary["unity_catalog_workspaces"] == 1
        assert summary["total_cluster_policies"] == 3
