---
title: Add User
description: "Creates a user object in Microsoft Entra ID."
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

Records user creation. Resolve whether the identity is cloud-managed, synchronized, or externally provisioned and inspect its enabled state and user type. Creating a user does not itself assign an administrator role, license, or application entitlement.

### Security Context

An unauthorized new cloud user can provide persistence (`T1136.003`). Onboarding and provisioning are common legitimate causes. The event does not expose usable credentials or prove sign-in succeeded; enabled status alone does not bypass authentication policies.

### Log Source

Microsoft Entra directory audit logs with `activityDisplayName: Add user` and `category: UserManagement`. Check `result`/`resultReason` and correlate stable object IDs. The sample uses Microsoft Graph `directoryAudit`-style JSON; Azure Monitor `AuditLogs` exports use different field names and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Actor creating the user (or `initiatedBy.app.servicePrincipalId` for automated provisioning); verify authorization independently. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | New user’s stable directory object ID. |
| `targetResources[].userPrincipalName` | Sign-in name assigned to the new user account. |
| `targetResources[].modifiedProperties` | Recorded attributes such as `AccountEnabled` and `UserType` (`Member` vs. `Guest`); not a guaranteed complete profile. |
| `correlationId` | Links user creation to immediate group additions, role grants, or authentication-method registrations. |

### What to Investigate

1. Confirm the recorded outcome and match the initiating identity, target, and timing to an approved change.
2. Match the user to an approved identity/provisioning request (compare with [Invite External User](/events/azure-invite-external-user/) for B2B guests) and verify the initiating identity’s authority.
3. Inspect actual group membership, [directory role assignments](/events/azure-add-member-to-role/), licenses, and app assignments separately.
4. Correlate [authentication-method registration](/events/azure-admin-registered-security-info/), sign-ins, and downstream activity; avoid inferring the administrator’s role from their name.

### Sample Event

**Synthetic scenario.** The sample records creation of an enabled Member user. Contractor status, administrator role, and the exact client interface are not established by the record.

Exact field presence, target ordering, modified-property names, and payload serialization remain unverified against captured logs. Treat these examples as illustrations, not guaranteed schemas or complete change histories.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000000000010_3F8AA_30277124",
  "category": "UserManagement",
  "correlationId": "90000000-0000-4000-8000-000000000010",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add user",
  "activityDateTime": "2026-04-15T14:08:42.1827341Z",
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
      "id": "30000000-0000-4000-8000-000000000111",
      "displayName": "Luna Lovegood",
      "type": "User",
      "userPrincipalName": "luna@fantasticlogs.cloud",
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "AccountEnabled",
          "oldValue": "[]",
          "newValue": "[true]"
        },
        {
          "displayName": "DisplayName",
          "oldValue": "[]",
          "newValue": "[\"Luna Lovegood\"]"
        },
        {
          "displayName": "UserPrincipalName",
          "oldValue": "[]",
          "newValue": "[\"luna@fantasticlogs.cloud\"]"
        },
        {
          "displayName": "UserType",
          "oldValue": "[]",
          "newValue": "[\"Member\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"AccountEnabled, DisplayName, UserPrincipalName, UserType\""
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

- [Microsoft Graph: Create user](https://learn.microsoft.com/en-us/graph/api/user-post-users?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
