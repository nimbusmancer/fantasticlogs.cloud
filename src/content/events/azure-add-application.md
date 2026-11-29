---
title: Add Application
description: "Creates an application registration in Microsoft Entra ID."
tactics:
  - persistence
techniques:
  - T1136.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering and modifiedProperties serialization await lab capture."
---

### Event

Creates the application object that describes an app’s identity configuration. Its object ID differs from its application (client) ID. A service principal is the tenant-local identity; portal registration can create both, while API workflows can create them separately. Registration alone does not establish a usable credential, consent grant, or successful authentication.

### Security Context

An unauthorized registration can prepare persistent cloud identity access (contextual `T1136.003`). Normal software onboarding produces the same event. Do not call a registration an established backdoor without evidence of how the app authenticates and what it can access.

### Log Source

Microsoft Entra directory audit logs with `activityDisplayName: Add application` and `category: ApplicationManagement`. Check `result`/`resultReason` and correlate stable object IDs. The sample uses Microsoft Graph `directoryAudit`-style JSON; Azure Monitor `AuditLogs` exports use different field names and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | User initiating the registration (or `initiatedBy.app.servicePrincipalId` for app-initiated calls); a display name is not a permission record. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with sign-in logs. |
| `targetResources[].id` | Application object ID; distinct from the application (client) `AppId` inside `modifiedProperties`. |
| `targetResources[].modifiedProperties` | Captures `AppId`, `DisplayName`, `SignInAudience`, `AvailableToOtherTenants`, and `AppAddress` redirect URIs. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Links this registration to companion service-principal creation and credential events. |

### What to Investigate

1. Confirm the recorded outcome and match the initiating identity, target, and timing to an approved change.
2. Verify the app owner, registration approval, sign-in audience (`AzureADMyOrg` vs. multi-tenant), and redirect URI configuration.
3. Correlate [Add Service Principal](/events/azure-add-service-principal/), [Add Owner To Application](/events/azure-add-owner-to-application/), [Add Federated Identity Credential](/events/azure-add-federated-identity-credential/), and consent/role grants by stable identifiers.
4. Review subsequent sign-ins and resource activity; neither a client ID nor a requested permission proves access.

### Sample Event

**Synthetic scenario.** The sample records a single-tenant application registration. The application object ID and client ID are intentionally distinct; no compromise or credential creation is established.

Exact field presence, target ordering, modified-property names, and payload serialization remain unverified against captured logs. Treat these examples as illustrations, not guaranteed schemas or complete change histories.

```json
{
  "id": "Directory_90000000-0000-4000-8000-001010011011_4C2E9_77298311",
  "category": "ApplicationManagement",
  "correlationId": "90000000-0000-4000-8000-001010011011",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add application",
  "activityDateTime": "2026-04-15T15:42:09.5162088Z",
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
      "id": "40000000-0000-4000-8000-001010011010",
      "displayName": "BoggartImpersonator",
      "type": "Application",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "AppAddress",
          "oldValue": "[]",
          "newValue": "[{\"AddressType\":0,\"Address\":\"https://login.microsoftonline.com/common/oauth2/nativeclient\"}]"
        },
        {
          "displayName": "AppId",
          "oldValue": "[]",
          "newValue": "[\"40000000-0000-4000-8000-001010011012\"]"
        },
        {
          "displayName": "DisplayName",
          "oldValue": "[]",
          "newValue": "[\"BoggartImpersonator\"]"
        },
        {
          "displayName": "AvailableToOtherTenants",
          "oldValue": "[]",
          "newValue": "[false]"
        },
        {
          "displayName": "SignInAudience",
          "oldValue": "[]",
          "newValue": "[\"AzureADMyOrg\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"AppAddress, AppId, DisplayName, AvailableToOtherTenants, SignInAudience\""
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

- [Microsoft Graph: Create application](https://learn.microsoft.com/en-us/graph/api/application-post-applications?view=graph-rest-1.0)
- [Apps & service principals in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/app-objects-and-service-principals)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
