---
title: Add Owner To Application
description: "Adds an owner to a Microsoft Entra application registration."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering awaits lab capture."
---

### Event

Changes ownership of the application object. Application registration ownership and enterprise-application (service-principal) ownership are distinct. Owners can manage supported settings and credentials on their owned application; adding an owner is not itself a tenant-wide administrator assignment or a new API consent grant.

### Security Context

Unauthorized ownership changes confer delegated cloud administrative permissions over a workload identity (`T1098.003`), including later credential changes. Adding the owner requires existing authorization; this event is not evidence that an Application Administrator boundary was bypassed. Any resulting workload access depends on effective grants and authentication.

### Log Source

Microsoft Entra directory audit logs with `activityDisplayName: Add owner to application` and `category: ApplicationManagement`. Check `result`/`resultReason` and correlate stable object IDs. The sample uses Microsoft Graph `directoryAudit`-style JSON; Azure Monitor `AuditLogs` exports use different field names and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Actor adding the owner (or `initiatedBy.app.servicePrincipalId`); verify application-management authority. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with sign-in logs. |
| `targetResources[].id` | Identifies both the application object and the added owner by stable object IDs and `type` rather than assuming array order. |
| `targetResources[].modifiedProperties` | Attached to the added owner (`User` / `ServicePrincipal`) target resource; captures `Application.DisplayName`, `Application.ObjectID`, and `Application.AppId` as JSON-quoted scalar strings (`oldValue: null`), rather than a literal `Owner` property key. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Correlates this ownership grant with subsequent credential or federated trust modifications. |

### What to Investigate

1. Confirm the recorded outcome and match the initiating identity, target, and timing to an approved change.
2. Verify approval, the actor’s effective authorization, and the added owner’s identity.
3. Compare application and service-principal ownership independently, then inspect [federated credential](/events/azure-add-federated-identity-credential/), [service principal credential](/events/azure-microsoft-directory-serviceprincipals-credentials-update/), and permission changes.
4. Correlate workload sign-ins and resource operations before claiming use of the application’s access.

### Sample Event

**Synthetic scenario.** Draco is illustrated as the added owner of a Phoenix-Backup application registration. The event shows neither credential creation nor a new consent grant.

Exact field presence, target ordering, modified-property names, and payload serialization remain unverified against captured logs. Treat these examples as illustrations, not guaranteed schemas or complete change histories.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000001100111_4E1F2_82919011",
  "category": "ApplicationManagement",
  "correlationId": "90000000-0000-4000-8000-000001100111",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add owner to application",
  "activityDateTime": "2026-04-15T18:42:11.7203814Z",
  "loggedByService": "Core Directory",
  "operationType": "Add",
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
      "id": "30000000-0000-4000-8000-001010011010",
      "displayName": "Draco Malfoy",
      "type": "User",
      "userPrincipalName": "draco@fantasticlogs.cloud",
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "Application.DisplayName",
          "oldValue": null,
          "newValue": "\"Phoenix-Backup\""
        },
        {
          "displayName": "Application.ObjectID",
          "oldValue": null,
          "newValue": "\"40000000-0000-4000-8000-000000000001\""
        },
        {
          "displayName": "Application.AppId",
          "oldValue": null,
          "newValue": "\"40000000-0000-4000-8000-000000000099\""
        }
      ]
    },
    {
      "id": "40000000-0000-4000-8000-000000000001",
      "displayName": "Phoenix-Backup",
      "type": "Application",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": []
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

- [Microsoft Graph: Add application owner](https://learn.microsoft.com/en-us/graph/api/application-post-owners?view=graph-rest-1.0)
- [Microsoft Entra default user permissions](https://learn.microsoft.com/en-us/entra/fundamentals/users-default-permissions)
- [Apps & service principals in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
