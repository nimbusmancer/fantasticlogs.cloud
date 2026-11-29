---
title: Disable Strong Authentication
description: "Records removal of a user’s per-user MFA requirement."
tactics:
  - persistence
  - defense-impairment
techniques:
  - T1556.006
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; StrongAuthenticationRequirement modifiedProperties serialization awaits lab capture."
---

### Event

This legacy-named audit activity concerns per-user strong-authentication requirements. A disabled per-user MFA state does not disable MFA required by Conditional Access or security defaults. Inspect effective policies and authentication results rather than treating this as a universal MFA-off switch.

### Security Context

Unauthorized MFA changes may weaken authentication (`T1556.006`) for defense impairment or persistence. Policy migration can legitimately disable per-user MFA while enforcing it elsewhere. This change does not make an old password work after a password reset or prove all future logins need only a password.

### Log Source

Microsoft Entra directory audit logs (`category: UserManagement`). The sample uses `activityDisplayName: Disable Strong Authentication`. Match target IDs and `result`, not a display name alone; Microsoft Graph-style JSON and Azure Monitor `AuditLogs` exports use different wrappers and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Actor modifying per-user MFA state (flag self-modification or unexpected admins). |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Affected user’s stable object ID paired with `targetResources[].userPrincipalName`. |
| `targetResources[].modifiedProperties` | Captures `StrongAuthenticationRequirement` transitions (`oldValue` state `1` / `2` cleared to `[]`). |
| `additionalDetails` | Client hints such as `User-Agent`; user-agent text alone does not establish a specific legacy API/module. |
| `correlationId` | Correlates MFA weakening with Conditional Access changes or sign-in attempts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved change ticket.
2. Verify the change was approved and the caller had appropriate Entra authority.
3. Check [Conditional Access policy changes](/events/azure-update-conditional-access-policy/), security defaults, per-user settings, and the user’s [registered authentication methods](/events/azure-admin-registered-security-info/).
4. Review subsequent sign-in authentication details. Do not infer Entra authority from an Azure [elevateAccess](/events/azure-microsoft-authorization-elevateaccess-action/) event.

### Sample Event

**Synthetic scenario.** The sample removes a per-user requirement. It does not establish the effective MFA outcome or that MSOnline was used.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-001010011100_8E4F2_91187533",
  "category": "UserManagement",
  "correlationId": "90000000-0000-4000-8000-001010011100",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Disable Strong Authentication",
  "activityDateTime": "2026-04-15T18:04:51.6037229Z",
  "loggedByService": "Core Directory",
  "operationType": "Update",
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
          "displayName": "StrongAuthenticationRequirement",
          "oldValue": "[{\"State\":1,\"RememberDevicesNotIssuedBefore\":\"2026-01-15T00:00:00Z\"}]",
          "newValue": "[]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"StrongAuthenticationRequirement\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "Mozilla/5.0 (Windows NT; Microsoft Windows 10.0.22631; en-US) PowerShell/7.4.1"
    }
  ]
}
```

### Sources

- [Microsoft Entra: Enable per-user Microsoft Entra multifactor authentication](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
