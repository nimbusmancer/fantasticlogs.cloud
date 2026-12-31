---
title: "Azure DevOps Audit: ServiceConnection / Library Modified"
description: "Records modification of an Azure DevOps Service Connection, pipeline approval gate, or secret Variable Group granting CI/CD access into Azure subscriptions."
tactics:
  - persistence
  - privilege-escalation
  - execution
techniques:
  - T1098.003
  - T1677
csp: Azure
service: Azure - Azure DevOps
tags: ["Azure", "Azure DevOps", "CI-CD", "Supply Chain"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Azure DevOps Auditing events & AzureDevOpsAuditing table reference; MITRE ATT&CK v19.1). Sample is synthetic; exact Data payload keys for Library.ServiceConnectionModified await lab capture."
---

### Event

Records an Azure DevOps Auditing event (`area: "Library"` / `"Pipelines"`, `actionId: "Library.ServiceConnectionModified"` or companion `Library.VariableGroupModified`, `Pipelines.ResourceAuthorizedForPipeline`, and `Pipelines.ResourceAuthorizedForProject`) when a user modifies an Azure Resource Manager **Service Connection**, opens it to one or all pipelines (`Grant access permission to all pipelines`), alters approval checks, or edits a secret Variable Group. Specifically, `Library.ServiceConnectionModified` captures edits to an existing Service Connection, while enabling "Grant access permission to all pipelines" emits `Pipelines.ResourceAuthorizedForProject` and per-pipeline authorizations emit `Pipelines.ResourceAuthorizedForPipeline`. Because Azure DevOps Service Connections are backed by high-privilege Entra ID service principals or Workload Identity Federation trusts holding subscription `Owner`/`Contributor` roles, weakening a Service Connection effectively hands Azure subscription control to any YAML pipeline in that project.

### Security Context

Compromising CI/CD Service Connections and Variable Groups is one of the highest-impact cloud privilege-escalation and pipeline-abuse paths (`T1098.003` — Additional Cloud Roles, `T1677` — Poisoned Pipeline Execution). An attacker who gains Project Administrator or Endpoint Administrator rights in Azure DevOps can disable manual approval checks on a production ARM Service Connection, toggle "Grant access permission to all pipelines," or add an unauthorized pipeline to execute arbitrary Azure actions during a rogue build run—all while appearing in Azure Activity Logs as the trusted CI/CD deployment service principal. Legitimate DevOps engineers periodically rotate credentials or onboard new pipelines, so alert on approval-gate removals, "all pipelines" grants, and modifications by unexpected `actorUPN` values or external IPs.

### Log Source

Azure DevOps Auditing (`AzureDevOpsAuditing` table in Azure Monitor Log Analytics / Microsoft Sentinel when Audit Streaming is configured, or queried via the Azure DevOps Audit REST API). **Not streamed to Sentinel by default:** requires enabling Auditing and configuring an Azure Monitor Log Analytics / Event Grid / Splunk stream in Organization Settings. **Log Analytics schema note:** the Sample Event shows the Azure DevOps Audit REST API camelCase JSON shape, whereas the Log Analytics `AzureDevOpsAuditing` table maps `actionId` to `OperationName` and uses case-sensitive PascalCase columns (`OperationName`, `Area`, `ActorUPN`, `IpAddress`, `ProjectName`, `AuthenticationMechanism`, `Data`, `Details`, `TimeGenerated`, `UserAgent`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `actionId` | Exact DevOps audit operation (`Library.ServiceConnectionModified`, `Library.VariableGroupModified`, `Pipelines.ResourceAuthorizedForPipeline`, `Pipelines.ResourceAuthorizedForProject`, `Security.ModifyPermission`; mapped to `OperationName` in Log Analytics `AzureDevOpsAuditing`). |
| `area` | Functional Azure DevOps domain (`Library`, `Pipelines`, `Security`, `Git`, `Token`; `Area` in Log Analytics). |
| `actorUPN` | Entra ID user principal modifying the Service Connection or Variable Group (pair with `actorUserId`; `ActorUPN` in Log Analytics). |
| `ipAddress` | Source IP submitting the change; correlate with `userAgent` and `authenticationMechanism` (`OAuth`, `PAT`, `AadCookie`; `IpAddress`/`AuthenticationMechanism` in Log Analytics). |
| `projectName` | Azure DevOps project containing the modified Service Connection or Variable Group (`ProjectName` in Log Analytics). |
| `data` | Event-specific payload (`Data` in Log Analytics): `Library.ServiceConnectionModified` records `ConnectionName`, `ConnectionType`, `ConnectionId`, and `ProjectId`; `Pipelines.ResourceAuthorizedForProject` records `ResourceType` and `ResourceId`; `Pipelines.ResourceAuthorizedForPipeline` adds `PipelineId`. |

### What to Investigate

1. Inspect `data` (`ConnectionName`, `ConnectionType`, `ConnectionId` on `Library.ServiceConnectionModified`) and check companion `Pipelines.ResourceAuthorizedForProject` / `Pipelines.ResourceAuthorizedForPipeline` (`ResourceType`, `ResourceId`, `PipelineId`) or `Security.ModifyPermission` events to verify whether access controls or approval gates on a production ARM Service Connection were weakened.
2. Pivot into Azure DevOps `Pipelines` and `Git` audit logs around `timestamp` for newly committed `azure-pipelines.yml` edits, queued builds using that Service Connection, or newly created Personal Access Tokens (`Token.PatCreateEvent`).
3. Trace the Service Connection's backing Entra ID service principal inside [Entra service principal sign-ins](/events/azure-entra-signinlogs-serviceprincipal/), [federated identity credential additions](/events/azure-add-federated-identity-credential/), and `AzureActivity` logs to confirm whether the CI/CD identity performed unauthorized subscription mutations.
4. Restore mandatory approval/branch checks on production Service Connections and rotate any exposed client secrets or PATs.

### Sample Event

**Synthetic scenario.** Draco modifies production ARM Service Connection `sc-azure-prod-owner` in project `Platform-Infra` (`Library.ServiceConnectionModified`) using a Personal Access Token (`authenticationMechanism: PAT`) from an external IP. Toggling "Grant access permission to all pipelines" emits a separate `Pipelines.ResourceAuthorizedForProject` event (`area: "Pipelines"`). Exact `data` payload keys remain unverified against a live lab capture.

```json
{
  "id": "90000000-0000-4000-8000-000400000161",
  "correlationId": "90000000-0000-4000-8000-000400000162",
  "activityId": "90000000-0000-4000-8000-000400000163",
  "actorUserId": "30000000-0000-4000-8000-001010011010",
  "actorUPN": "draco@fantasticlogs.cloud",
  "authenticationMechanism": "PAT",
  "timestamp": "2026-04-15T20:09:11.4192084Z",
  "scopeType": "Organization",
  "scopeDisplayName": "fantasticlogs-ado",
  "projectId": "60000000-0000-4000-8000-000055001101",
  "projectName": "Platform-Infra",
  "ipAddress": "203.0.113.66",
  "userAgent": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
  "actionId": "Library.ServiceConnectionModified",
  "area": "Library",
  "category": "Modify",
  "categoryDisplayName": "Modify",
  "details": "Modified Service Connection \"sc-azure-prod-owner\" of type azurerm.",
  "data": {
    "ConnectionId": "60000000-0000-4000-8000-000055002201",
    "ConnectionName": "sc-azure-prod-owner",
    "ConnectionType": "azurerm",
    "ProjectId": "60000000-0000-4000-8000-000055001101"
  }
}
```

### Sources

- [Azure DevOps: Auditing events reference](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-events?view=azure-devops)
- [Azure DevOps: Create audit streaming](https://learn.microsoft.com/en-us/azure/devops/organizations/audit/auditing-streaming?view=azure-devops)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1677](https://attack.mitre.org/techniques/T1677/)
