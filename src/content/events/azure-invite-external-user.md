---
title: Invite External User
description: "Invites an external identity to collaborate in a Microsoft Entra tenant."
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

Creates a B2B invitation and can create a guest user object; the invitation API also supports resetting redemption for an existing guest. Sending an invitation, redeeming it, signing in, and receiving application/resource assignments are separate steps. Invitation success does not grant unrestricted tenant-resource access.

### Security Context

Unauthorized guest onboarding can prepare persistent cloud access (contextual `T1136.003`). Approved partner collaboration is common. Verify the identity, sponsor, collaboration restrictions, and actual entitlements before asserting a backdoor.

### Log Source

Microsoft Entra directory audit logs (`category: UserManagement`). The sample uses `activityDisplayName: Invite external user`. Match target IDs and `result`, not a display name alone; Microsoft Graph-style JSON and Azure Monitor `AuditLogs` exports use different wrappers and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Actor sending the external guest invitation; verify Guest Inviter or administrator authority. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Guest user object ID created or targeted in the tenant, paired with `targetResources[].userPrincipalName` (`#EXT#`). |
| `targetResources[].modifiedProperties` | Captures `InvitedUserEmailAddress`, `UserType` (`Guest`), `AccountEnabled`, and `UserPrincipalName`. |
| `additionalDetails` | Captures `InvitedUserEmailAddress` and `User-Agent` where recorded. |
| `correlationId` | Correlates guest invitation with redemption, group additions, and role assignments. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Match the invitation to a sponsor and approved collaboration purpose (compare with internal [Add User](/events/azure-add-user/)); verify the actor’s invitation authority.
3. Check guest existence, redemption state, cross-tenant/external-collaboration restrictions, and Conditional Access.
4. Correlate group, app, and [role assignments](/events/azure-add-member-to-role/) with guest sign-ins. An invitation alone proves neither redemption nor resource use.

### Sample Event

**Synthetic scenario.** The sample illustrates an invitation for an external guest. External-account control, the inviter’s administrator role, and successful redemption are not established.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000001110011_4F7E2_61082451",
  "category": "UserManagement",
  "correlationId": "90000000-0000-4000-8000-000001110011",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Invite external user",
  "activityDateTime": "2026-04-15T19:51:08.4172395Z",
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
      "id": "30000000-0000-4000-8000-001010011100",
      "displayName": "outside.draco_evilcorp.example#EXT#@fantasticlogs.cloud",
      "type": "User",
      "userPrincipalName": "outside.draco_evilcorp.example#EXT#@fantasticlogs.cloud",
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
          "newValue": "[\"outside.draco\"]"
        },
        {
          "displayName": "InvitedUserEmailAddress",
          "oldValue": "[]",
          "newValue": "[\"outside.draco@evilcorp.example\"]"
        },
        {
          "displayName": "UserPrincipalName",
          "oldValue": "[]",
          "newValue": "[\"outside.draco_evilcorp.example#EXT#@fantasticlogs.cloud\"]"
        },
        {
          "displayName": "UserType",
          "oldValue": "[]",
          "newValue": "[\"Guest\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"AccountEnabled, DisplayName, InvitedUserEmailAddress, UserPrincipalName, UserType\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "InvitedUserEmailAddress",
      "value": "outside.draco@evilcorp.example"
    },
    {
      "key": "User-Agent",
      "value": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)"
    }
  ]
}
```

### Sources

- [Microsoft Graph: Create invitation](https://learn.microsoft.com/en-us/graph/api/invitation-post?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1136.003](https://attack.mitre.org/techniques/T1136/003/)
