---
title: Reset User Password
description: "Records an administrative password reset for a Microsoft Entra user."
tactics:
  - persistence
  - privilege-escalation
  - impact
techniques:
  - T1098
  - T1531
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Entra audit activities reference; MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering and additionalDetails serialization await lab capture."
---

### Event

Resets a user password through an authorized administrative workflow. Authority depends on the initiating role and the target’s administrative status and scope; Azure resource administration is not Entra password-reset authority. A reset does not remove MFA or Conditional Access requirements, and session effects require separate verification.

### Security Context

Unauthorized password changes can support persistent account takeover or effective privilege escalation when targeting a higher-privileged user (`T1098`), while simultaneously locking the legitimate user out of their account (`T1531`, matching AWS `UpdateLoginProfile`). Approved help-desk recovery is common. This record does not prove a compromised Global Administrator, immediate takeover, or termination of every existing application session.

### Log Source

Microsoft Entra directory audit logs (`category: UserManagement`). **Dual-operation coverage note:** monitor **both** `activityDisplayName: "Reset user password"` (`loggedByService: "Core Directory"`) and `activityDisplayName: "Reset password (by admin)"` (`loggedByService: "Self-service Password Management"`), since administrative password resets triggered via SSPR/portal admin workflows emit the latter rather than `Reset user password`. Contrast with self-service counterparts (`Reset password (self-service)`, `Change password (self-service)`, and `Change user password`). Match `result`, actor, and target IDs; Microsoft Graph-style exports and Azure Monitor `AuditLogs` wrappers differ.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Administrative password reset (`Reset user password` under `Core Directory`, or `Reset password (by admin)` under `Self-service Password Management`; distinct from self-service `Reset password (self-service)`, `Change password (self-service)`, and `Change user password`). |
| `initiatedBy.user.userPrincipalName` | Administrator performing the reset; verify Helpdesk, User, or Privileged Authentication Administrator authority for the target tier. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Target user’s stable object ID paired with `targetResources[].userPrincipalName`. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Correlates password reset with adjacent MFA method registrations or sign-in attempts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved support ticket.
2. Verify the actor’s Entra role, target privilege/scope, and out-of-band user confirmation.
3. Check password-reset outcome, forced-change requirements, and hybrid password-writeback context where relevant.
4. Correlate [MFA method registrations](/events/azure-admin-registered-security-info/), [authentication method updates](/events/azure-update-user-authentication-methods/), [MFA disablement](/events/azure-disable-strong-authentication/), sign-ins, and session revocation before attributing access or lockout.

### Sample Event

**Synthetic scenario.** The sample reports a successful reset for Hermione. It contains neither the temporary password nor proof of subsequent sign-in or total session termination.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000100011101_5A7C2_44091237",
  "category": "UserManagement",
  "correlationId": "90000000-0000-4000-8000-000100011101",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Reset user password",
  "activityDateTime": "2026-04-15T18:09:12.7218042Z",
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
      "value": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)"
    }
  ]
}
```

### Sources

- [Microsoft Entra: Manage user authentication methods for MFA](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userdevicesettings)
- [Microsoft Entra built-in roles and permissions reference](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1098](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
