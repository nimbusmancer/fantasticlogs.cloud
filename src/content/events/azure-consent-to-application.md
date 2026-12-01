---
title: Consent To Application
description: "Records consent to an application\u2019s requested permissions."
tactics:
  - credential-access
  - persistence
  - privilege-escalation
techniques:
  - T1528
  - T1671
  - T1098.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering and ConsentAction/ConsentContext modifiedProperties serialization await lab capture."
---

### Event

Records application consent; inspect the actual grants to distinguish delegated scopes from application permissions. Tenant-wide delegated admin consent removes the need for each user to consent to approved scopes. It does not convert delegated access into app-only access or create a signed-in session for every user.

### Security Context

Illicit consent can enable application-token abuse (contextual `T1528`), establish persistent OAuth cloud application integration (`T1671`), or grant elevated cloud/directory API permissions (`T1098.003`). Legitimate onboarding uses the same event. Delegated access acts on behalf of an authenticated user and is bounded by the granted scopes, the user’s access, and applicable policies; this event is not proof of stolen tokens or data reads.

### Log Source

Microsoft Entra directory audit logs with `activityDisplayName: Consent to application` and `category: ApplicationManagement`. Check `result`/`resultReason` and correlate stable object IDs. The sample uses Microsoft Graph `directoryAudit`-style JSON; Azure Monitor `AuditLogs` exports use different field names and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | User or administrator granting consent; verify admin-consent authority when `IsAdminConsent` is `True`. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the consenting user; correlate with Entra sign-in logs. |
| `targetResources[].id` | Client service principal object ID; resolve resource, scope, `consentType`, and `principalId` from actual grants. |
| `targetResources[].modifiedProperties` | Captures `ConsentAction.Permissions`, `ConsentContext.IsAdminConsent`, `ConsentContext.OnBehalfOfAll`, and `TargetId.ServicePrincipalNames`. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Correlates consent with companion service-principal creation and app-role assignment records. |

### What to Investigate

1. Confirm the recorded outcome and match the initiating identity, target, and timing to an approved change.
2. Verify consent approval and the actor’s authority; Azure [elevateAccess](/events/azure-microsoft-authorization-elevateaccess-action/) does not assign the Entra Global Administrator role.
3. Inspect delegated `oauth2PermissionGrants`, [service principal creation](/events/azure-add-service-principal/), and [application app-role assignments](/events/azure-add-app-role-assignment-to-service-principal/) separately. `AllPrincipals` is tenant-wide consent, not a token for every user.
4. Correlate user/workload sign-ins, token context where available, and resource audit evidence before claiming mailbox or file access.

### Sample Event

**Synthetic scenario.** The sample illustrates tenant-wide admin consent for delegated Mail.Read, Files.Read.All, and User.Read.All. It does not demonstrate app-only permission, refresh-token issuance, or organization-wide unattended data access.

Exact field presence, target ordering, modified-property names, and payload serialization remain unverified against captured logs. Treat these examples as illustrations, not guaranteed schemas or complete change histories.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000001101111_6E5D2_38492170",
  "category": "ApplicationManagement",
  "correlationId": "90000000-0000-4000-8000-000001101111",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Consent to application",
  "activityDateTime": "2026-04-15T19:24:17.0381728Z",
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
          "displayName": "ConsentAction.Permissions",
          "oldValue": "[]",
          "newValue": "[\"Scope: Mail.Read, Files.Read.All, User.Read.All\"]"
        },
        {
          "displayName": "ConsentContext.IsAdminConsent",
          "oldValue": "[]",
          "newValue": "[\"True\"]"
        },
        {
          "displayName": "ConsentContext.OnBehalfOfAll",
          "oldValue": "[]",
          "newValue": "[\"True\"]"
        },
        {
          "displayName": "ConsentContext.Tags",
          "oldValue": "[]",
          "newValue": "[\"WindowsAzureActiveDirectoryIntegratedApp\"]"
        },
        {
          "displayName": "TargetId.ServicePrincipalNames",
          "oldValue": "[]",
          "newValue": "[\"40000000-0000-4000-8000-001010011010\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"ConsentAction.Permissions, ConsentContext.IsAdminConsent, ConsentContext.OnBehalfOfAll, ConsentContext.Tags, TargetId.ServicePrincipalNames\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
  ]
}
```

### Sources

- [Microsoft Entra: Permissions and consent overview](https://learn.microsoft.com/en-us/entra/identity-platform/permissions-consent-overview)
- [Microsoft Entra: Delegated access primer](https://learn.microsoft.com/en-us/entra/identity-platform/delegated-access-primer)
- [Microsoft Graph: oAuth2PermissionGrant resource type](https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)
- [MITRE ATT&CK T1671](https://attack.mitre.org/techniques/T1671/)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
