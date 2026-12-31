---
title: Add App Role Assignment To Service Principal
description: "Grants a resource application role to a client service principal."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering and resourceId presence await lab capture."
---

### Event

Creates an app-role assignment linking a client `principalId` to a resource service principal’s `resourceId` and `appRoleId`. For API permissions granted to a service principal, this represents application permission rather than delegated user consent. Resolve all three IDs and the resource’s role definition.

### Security Context

Unauthorized app-role grants can expand workload privileges (`T1098.003`). The sample’s Microsoft Graph `RoleManagement.ReadWrite.Directory` application permission is highly privileged and permits directory RBAC management without a signed-in user. Authentication, a suitable token, and successful API calls are still separate evidence.

### Log Source

Microsoft Entra directory audit logs with `activityDisplayName: Add app role assignment to service principal` and `category: ApplicationManagement`. Check `result`/`resultReason` and correlate stable object IDs. The sample uses Microsoft Graph `directoryAudit`-style JSON; Azure Monitor Log Analytics `AuditLogs` exports use PascalCase top-level columns (`OperationName`, `Category`, `LoggedByService`, `InitiatedBy`, `TargetResources`, `Result`, `CorrelationId`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Actor granting the application permission (or `initiatedBy.app.servicePrincipalId` for workload grants); verify authorization independently. |
| `initiatedBy.user.ipAddress` | Source IP recorded by Entra for the initiating actor; correlate with sign-in records. |
| `targetResources[].id` | Service-principal object ID recorded on the target resource — production Entra records may list the client SP receiving the grant and/or the resource SP (such as `Microsoft Graph`); do not confuse client `appId` with tenant-local service-principal object IDs. |
| `targetResources[].modifiedProperties` | Captures `AppRole.Id`, `AppRole.Value`, and `AppRole.DisplayName` (serialized as JSON-quoted strings), and often includes `ServicePrincipal.ObjectID` / `ServicePrincipal.DisplayName` to identify the companion service principal; resolve the role against the resource service principal and verify `resourceId` independently. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Correlates this grant with adjacent directory audit entries and sign-in activity. |

### What to Investigate

1. Confirm the recorded outcome and match the initiating identity, target, and timing to an approved change.
2. Verify the granting identity’s authorization and the approved workload requirement.
3. Resolve recipient, resource service principal, and app role; compare all existing assignments, [service principal creation](/events/azure-add-service-principal/), and [service principal credential changes](/events/azure-microsoft-directory-serviceprincipals-credentials-update/).
4. Correlate workload sign-ins, [application consent grants](/events/azure-consent-to-application/), and directory-role changes. A grant is not evidence that any role assignment was subsequently created.

### Sample Event

**Synthetic scenario.** The example names Graph application permission RoleManagement.ReadWrite.Directory with its documented ID. The resource service-principal ID is absent from this illustrative audit payload and must be resolved from the assignment; no subsequent privilege use is shown.

Exact field presence, target ordering, modified-property names, and payload serialization remain unverified against captured logs. Treat these examples as illustrations, not guaranteed schemas or complete change histories.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000001100100_7C3D8_44528916",
  "category": "ApplicationManagement",
  "correlationId": "90000000-0000-4000-8000-000001100100",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add app role assignment to service principal",
  "activityDateTime": "2026-04-15T17:48:14.6720581Z",
  "loggedByService": "Core Directory",
  "operationType": "Assign",
  "initiatedBy": {
    "app": null,
    "user": {
      "id": "30000000-0000-4000-8000-001010011010",
      "displayName": "Draco Malfoy",
      "userPrincipalName": "draco@fantasticlogs.cloud",
      "ipAddress": "203.0.113.66"
    }
  },
  "targetResources": [
    {
      "id": "40000000-0000-4000-8000-001010011011",
      "displayName": "BoggartImpersonator",
      "type": "ServicePrincipal",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "AppRole.DisplayName",
          "oldValue": null,
          "newValue": "\"Read and write all directory RBAC settings\""
        },
        {
          "displayName": "AppRole.Id",
          "oldValue": null,
          "newValue": "\"9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8\""
        },
        {
          "displayName": "AppRole.Value",
          "oldValue": null,
          "newValue": "\"RoleManagement.ReadWrite.Directory\""
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"AppRole.DisplayName, AppRole.Id, AppRole.Value\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)"
    }
  ]
}
```

### Sources

- [Microsoft Graph: Grant an appRoleAssignment to a servicePrincipal](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-post-approleassignments?view=graph-rest-1.0)
- [Microsoft Graph permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
