---
title: Admin Registered Security Info
description: "Records an administrator registering user authentication information."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.005
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Authentication Methods resultReason and modifiedProperties serialization await lab capture."
---

### Event

Records administrative registration of security information for a user. Determine the actual authentication method and whether it is enabled for MFA, passwordless sign-in, or self-service password reset (SSPR) under the applicable policies. Registration alone does not prove the method was used.

### Security Context

Unauthorized method registration enrolls an attacker-controlled authentication device or phone factor for persistent access or account takeover (`T1098.005`, matching AWS `EnableMFADevice`). Legitimate account recovery uses this workflow. A phone method does not automatically allow password reset: SSPR eligibility, accepted methods, required method count, and administrative-account restrictions matter.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: Authentication Methods`, `category: UserManagement`). The sample uses `activityDisplayName: Admin registered security info`. Match target IDs and `result`, not a display name alone; Microsoft Graph-style JSON and Azure Monitor `AuditLogs` exports use different wrappers and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Administrator registering the authentication method (verify Authentication Administrator or Privileged Authentication Administrator authority). |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating administrator; correlate with Entra sign-in logs. |
| `targetResources[].id` | Affected user’s stable object ID paired with `targetResources[].userPrincipalName`. |
| `result`, `resultReason` | Recorded outcome (`success` or `failure`) alongside `resultReason`, where Entra records the method registration description (e.g., phone, authenticator, or TAP method details) rather than a fabricated `additionalDetails` `AuthenticationMethod` key. |
| `targetResources[].modifiedProperties` | Method changes where populated (also correlate companion `Update user` authentication-method audit records). |
| `correlationId` | Links this registration with companion password resets or MFA policy changes. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved helpdesk/recovery ticket.
2. Verify operator authority and confirm out-of-band with the target user that the registration was expected.
3. Inspect the actual registered method (compare with [Update User Authentication Methods](/events/azure-update-user-authentication-methods/)) and applicable MFA/SSPR policies without exposing secret material.
4. Correlate [password resets](/events/azure-reset-user-password/), [MFA disablement](/events/azure-disable-strong-authentication/), and subsequent sign-ins; do not assume the operator controls the registered phone without separate evidence.

### Sample Event

**Synthetic scenario.** The sample identifies Phone as the method for Neville. It does not contain the number, prove attacker ownership, or show a password reset.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000001101110_8B2A4_55397128",
  "category": "UserManagement",
  "correlationId": "90000000-0000-4000-8000-000001101110",
  "result": "success",
  "resultReason": "Admin registered phone authentication method for user",
  "activityDisplayName": "Admin registered security info",
  "activityDateTime": "2026-04-15T19:14:02.7184310Z",
  "loggedByService": "Authentication Methods",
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
      "id": "30000000-0000-4000-8000-000000000100",
      "displayName": "Neville Longbottom",
      "type": "User",
      "userPrincipalName": "neville@fantasticlogs.cloud",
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

- [Microsoft Entra: Manage user authentication methods for MFA](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userdevicesettings)
- [Microsoft Entra: How self-service password reset works](https://learn.microsoft.com/en-us/entra/identity/authentication/concept-sspr-howitworks)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1098.005](https://attack.mitre.org/techniques/T1098/005/)
