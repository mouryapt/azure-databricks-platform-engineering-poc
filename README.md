# azure-databricks-platform-engineering-poc

A Python POC demonstrating Azure Databricks platform engineering for regulated fintech environments: Terraform-managed workspace lifecycle and cluster governance, RBAC and audit-log-driven compliance controls, and platform resilience through health monitoring, auto-scaling, and incident management.

## Domain Coverage

| Module | Concepts Demonstrated |
|--------|-----------------------|
| `workspace_provisioner.py` | Databricks workspace lifecycle, cluster policies, instance pools, VNET configuration, Unity Catalog |
| `platform_governance.py` | RBAC taxonomy, audit logging, compliance controls, access review workflows |
| `platform_resilience.py` | Health metrics, auto-scaling policies, incident management, SLA tracking, alert management |

## Key Features

- **Workspace Provisioner** — workspace state lifecycle (PLANNED → PROVISIONING → ACTIVE → SUSPENDED → DECOMMISSIONED); cluster policies with auto-termination, cost controls, and allowed instance type enforcement; instance pool management; VNET injection and private endpoint networking detection; Unity Catalog enablement tracking
- **Platform Governance** — RBAC assignment and revocation across data zones (raw/curated/analytical/gold); audit log recording with privileged event detection and failure tracking; compliance control lifecycle (UNDER_REVIEW → COMPLIANT / NON_COMPLIANT → REMEDIATED); compliance score calculation; access review workflows with approve/revoke/escalate
- **Platform Resilience** — health metric tracking with warning/critical thresholds and HealthStatus derivation; auto-scaling policies with scale-out/in decisions based on CPU thresholds; incident lifecycle with P1–P4 severity, MTTR calculation; SLA configuration with uptime budget computation; alert management with acknowledge workflow

## Tech Stack

- Python 3.11 — dataclasses, enums, type hints
- pytest — 85 unit tests, zero external dependencies

## Running Tests

```bash
python -m pytest tests/ -v --tb=short
```

## Project Structure

```
azure-databricks-platform-engineering-poc/
├── workspace_provisioner.py          # Databricks workspace lifecycle and cluster governance
├── platform_governance.py            # RBAC, audit logging, compliance, access reviews
├── platform_resilience.py            # Health monitoring, auto-scaling, incidents, SLA
└── tests/
    ├── test_workspace_provisioner.py
    ├── test_platform_governance.py
    └── test_platform_resilience.py
```
