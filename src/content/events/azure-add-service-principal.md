---
title: Add Service Principal
description: "Creates a tenant-local service principal in Microsoft Entra ID."
tactics:
  - persistence
techniques:
  - T1136.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering, modifiedProperties naming, and additionalDetails keys await lab capture."
---

### Event

Creates a service principal representing an application in a tenant. An application can have service principals in multiple tenants. Resolve its `appId`, `servicePrincipalType`, and owning organization; application, managed-identity, and legacy service principals have different lifecycle characteristics.

### Security Context

Unauthorized service-principal creation may establish a persistent cloud identity (`T1136.003`). Legitimate application onboarding and consent also create service principals. The object alone does not prove credentials exist, permissions were granted, or a workload authenticated.

### Log Source

Microsoft Entra directory audit logs with `activityDisplayName: Add service principal` and `category: ApplicationManagement`. Check `result`/`resultReason` and correlate stable object IDs. The sample uses Microsoft Graph `directoryAudit`-style JSON; Azure Monitor `AuditLogs` exports use different field names and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Actor creating the service principal (or `initiatedBy.app.servicePrincipalId`); verify onboarding authority. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Newly created tenant-local service-principal object ID (distinct from `AppPrincipalId`). |
| `targetResources[].modifiedProperties` | Captures `AppPrincipalId`, `ServicePrincipalType`, `AccountEnabled`, and `DisplayName` where recorded. |
| `additionalDetails` | Supplementary context such as `AppOwnerOrganizationId` (home tenant) and `User-Agent`; verify home-tenant ownership independently. |
| `correlationId` | Links service-principal provisioning to companion app registration, consent, and role-assignment events. |

### What to Investigate

1. Confirm the recorded outcome and match the initiating identity, target, and timing to an approved change.
2. Resolve the service principal to its [application registration](/events/azure-add-application/), home tenant, publisher, and approved workload.
3. Inspect [service principal credentials](/events/azure-microsoft-directory-serviceprincipals-credentials-update/), federation configuration, [consent grants](/events/azure-consent-to-application/), [app role assignments](/events/azure-add-app-role-assignment-to-service-principal/), and Azure RBAC roles independently.
4. Correlate workload sign-ins and resource activity. Do not infer home-tenant equality without tenant context.

### Sample Event

**Synthetic scenario.** An Application-type service principal is created for Phoenix-Backup. Unverified provisioning-type details are omitted; this record does not establish its permissions or use.

Exact field presence, target ordering, modified-property names, and payload serialization remain unverified against captured logs. Treat these examples as illustrations, not guaranteed schemas or complete change histories.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000000000100_5A1B7_55009912",
  "category": "ApplicationManagement",
  "correlationId": "90000000-0000-4000-8000-000000000100",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add service principal",
  "activityDateTime": "2026-04-15T16:11:53.4419006Z",
  "loggedByService": "Core Directory",
  "operationType": "Add",
  "initiatedBy": {
    "app": null,
    "user": {
      "id": "30000000-0000-4000-8000-000000000001",
      "displayName": "Hermione Granger",
      "userPrincipalName": "hermione@fantasticlogs.cloud",
      "ipAddress": "198.51.100.42"
    }
  },
  "targetResources": [
    {
      "id": "40000000-0000-4000-8000-000000000010",
      "displayName": "Phoenix-Backup",
      "type": "ServicePrincipal",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "AccountEnabled",
          "oldValue": "[]",
          "newValue": "[true]"
        },
        {
          "displayName": "AppPrincipalId",
          "oldValue": "[]",
          "newValue": "[\"40000000-0000-4000-8000-000000000001\"]"
        },
        {
          "displayName": "DisplayName",
          "oldValue": "[]",
          "newValue": "[\"Phoenix-Backup\"]"
        },
        {
          "displayName": "ServicePrincipalNames",
          "oldValue": "[]",
          "newValue": "[\"40000000-0000-4000-8000-000000000001\"]"
        },
        {
          "displayName": "ServicePrincipalType",
          "oldValue": "[]",
          "newValue": "[\"Application\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"AccountEnabled, AppPrincipalId, DisplayName, ServicePrincipalNames, ServicePrincipalType\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "AppOwnerOrganizationId",
      "value": "10000000-0000-4000-8000-000000000001"
    },
    {
      "key": "User-Agent",
      "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
  ]
}
```

### Sources

- [Microsoft Graph: Create servicePrincipal](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-post-serviceprincipals?view=graph-rest-1.0)
- [Apps & service principals in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
