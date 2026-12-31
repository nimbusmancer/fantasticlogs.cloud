---
title: Microsoft.Directory/servicePrincipals/credentials/update
description: "Adds or updates credentials on an Entra service principal."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.001
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Entra audit activities & Graph servicePrincipal docs; MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering and KeyDescription modifiedProperties serialization await lab capture."
---

### Event

The title is a directory permission. The illustrated audit activity is `Add service principal credentials`, targeting a `ServicePrincipal` object. Application registration credentials and service-principal credentials are separate object changes; ownership of one should not be assumed to establish authority over the other.

### Security Context

Unauthorized additional credentials can support persistent or elevated workload access (`T1098.001`), subject to effective permissions, credential expiry, and authentication policies. Creating a credential does not itself grant additional application permissions.

### Log Source

Microsoft Entra directory audit logs (`category: ApplicationManagement`), illustrated with `activityDisplayName: Add service principal credentials`. The catalog title is a permission label. Match target IDs and `result`; Microsoft Graph-style JSON and Azure Monitor `AuditLogs` exports use different wrappers and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Recorded Entra credential activity (`Add service principal credentials` vs. application credential updates). |
| `initiatedBy.user.userPrincipalName` | Actor adding the credential (or `initiatedBy.app.servicePrincipalId`); verify Cloud Application / Application Administrator authority. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Targeted `ServicePrincipal` object ID; distinguish tenant service principals from parent `Application` objects. |
| `targetResources[].modifiedProperties` | Captures `KeyDescription` (`KeyIdentifier`, `KeyType=Password` vs. `AsymmetricX509Cert`, `KeyUsage`, `DisplayName`); no secret value is logged. |
| `correlationId` | Correlates credential addition with preceding ownership grants or immediate workload sign-ins. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Confirm the target [service principal](/events/azure-add-service-principal/) object ID, initiating authority, any preceding [ownership changes](/events/azure-add-owner-to-application/), and approved credential rotation.
3. Inspect credential type, key ID, validity, [application registration credential updates](/events/azure-update-application-certificates-and-secrets/), [federated identity credentials](/events/azure-add-federated-identity-credential/), and previous/new credential inventory; avoid exposing secret values.
4. Correlate [service-principal sign-ins](/events/azure-entra-signinlogs-serviceprincipal/), effective [app role assignments](/events/azure-add-app-role-assignment-to-service-principal/), and Azure resource use; do not assume the new credential was used.

### Sample Event

**Synthetic scenario.** The sample adds a password credential to the Phoenix-Backup service principal. KeyDescription is illustrative metadata; no secret value, expiration, or subsequent authentication is shown.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000011001100_5E2F8_91029384",
  "category": "ApplicationManagement",
  "correlationId": "90000000-0000-4000-8000-000011001100",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add service principal credentials",
  "activityDateTime": "2026-04-15T19:18:32.7038714Z",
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
      "id": "40000000-0000-4000-8000-000000000010",
      "displayName": "Phoenix-Backup",
      "type": "ServicePrincipal",
      "userPrincipalName": null,
      "modifiedProperties": [
        {
          "displayName": "KeyDescription",
          "oldValue": "[]",
          "newValue": "[\"[KeyIdentifier=60000000-0000-4000-8000-000011001101,KeyType=Password,KeyUsage=Verify,DisplayName=BackupRotation2026]\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"KeyDescription\""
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

- [Microsoft Graph: servicePrincipal addPassword](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-addpassword?view=graph-rest-1.0)
- [Microsoft Entra built-in roles and directory permissions reference](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1098.001](https://attack.mitre.org/techniques/T1098/001/)
