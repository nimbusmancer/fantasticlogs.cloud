---
title: Update User Authentication Methods
description: "Records changes to a user\u2019s registered Entra authentication methods."
tactics:
  - persistence
  - privilege-escalation
  - defense-impairment
techniques:
  - T1556.006
  - T1098.005
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Graph fido2AuthenticationMethod & Authentication Methods docs; MITRE ATT&CK v19.1). Sample is synthetic; resultReason and modifiedProperties method deletion serialization await lab capture."
---

### Event

Covers administrative and self-service modifications or deletions of a user's registered Microsoft Entra authentication methods—including `Admin deleted security info`, `Admin updated security info`, `User deleted security info`, and `User registered security info` (whereas pure administrative enrollment is covered separately under [Admin Registered Security Info](/events/azure-admin-registered-security-info/)). Administrative method management requires appropriate authentication-administrator authority for the target; User Administrator should not be assumed sufficient for a privileged account. Registered methods, allowed methods, default selection, and authentication-strength requirements are separate.

### Security Context

Deleting or downgrading a user's phishing-resistant authentication methods (such as removing a FIDO2 key or Authenticator app via `Admin deleted security info`) weakens MFA controls (`T1556.006`), while replacing or adding an attacker-controlled factor supports persistent access and account takeover (`T1098.005`). Approved helpdesk recovery and device replacement generate the same activities, so correlate method deletions with immediate re-enrollment or password resets.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: Authentication Methods`, `category: UserManagement`), illustrated below with `activityDisplayName: Admin deleted security info` (also monitor `Admin updated security info`, `User deleted security info`, and `User registered security info`). Match `result`, actor, and target IDs. Microsoft Graph-style exports and Azure Monitor `AuditLogs` wrappers differ; exact modified-property and `additionalDetails` serialization still needs captured-log validation.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Distinguishes method deletion/updates (`Admin deleted security info`, `Admin updated security info`, `User deleted security info`) from enrollment (`Admin registered security info`). |
| `initiatedBy.user.userPrincipalName` | Actor modifying or deleting the method; verify Privileged Authentication Administrator authority for privileged targets. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Affected user’s stable object ID paired with `targetResources[].userPrincipalName`. |
| `resultReason` | Commonly describes the deleted or modified authentication method (for example, FIDO2 security key, Authenticator app, or phone method); pair with `targetResources[].modifiedProperties` and companion `Update user` authentication-method audit records rather than expecting an `AuthenticationMethod` key in `additionalDetails`. |
| `correlationId` | Correlates method deletion/downgrade with companion replacement registrations, password resets, or sign-ins. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved helpdesk/device-replacement workflow.
2. Verify actor permissions, target privilege/scope, and check whether a phishing-resistant method (FIDO2, Windows Hello, Authenticator) was deleted right before [Admin Registered Security Info](/events/azure-admin-registered-security-info/) enrolled a weaker factor.
3. Review prior/new method inventory, allowed-method policy, defaults, and authentication-strength requirements.
4. Correlate [password resets](/events/azure-reset-user-password/), [MFA disablement](/events/azure-disable-strong-authentication/), actual authentication method use, and sign-ins.

### Sample Event

**Synthetic scenario.** Draco deletes Hermione's registered FIDO2 security key (`Admin deleted security info`) to downgrade her MFA posture. Exact `resultReason` phrasing and `modifiedProperties` diffs remain unverified against a captured log; no replacement method enrollment or subsequent sign-in is shown.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000100100010_C2B41_38912407",
  "category": "UserManagement",
  "correlationId": "90000000-0000-4000-8000-000100100010",
  "result": "success",
  "resultReason": "Admin deleted FIDO2 security key method for user",
  "activityDisplayName": "Admin deleted security info",
  "activityDateTime": "2026-04-15T18:25:42.1148088Z",
  "loggedByService": "Authentication Methods",
  "operationType": "Delete",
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
      "id": "30000000-0000-4000-8000-000000000001",
      "displayName": "Hermione Granger",
      "type": "User",
      "userPrincipalName": "hermione@fantasticlogs.cloud",
      "groupType": null,
      "modifiedProperties": []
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

- [Microsoft Graph: Delete fido2AuthenticationMethod](https://learn.microsoft.com/en-us/graph/api/fido2authenticationmethod-delete?view=graph-rest-1.0)
- [Microsoft Graph: Authentication methods API overview](https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-overview?view=graph-rest-1.0)
- [Microsoft Entra: Manage user authentication methods for MFA](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userdevicesettings)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
- [MITRE ATT&CK T1098.005](https://attack.mitre.org/techniques/T1098/005/)
