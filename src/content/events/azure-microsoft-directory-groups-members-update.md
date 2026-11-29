---
title: Microsoft.Directory/groups/members/update
description: "Updates membership of an Entra group that is not role-assignable."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering and modifiedProperties serialization await lab capture."
---

### Event

The title is an Entra directory permission name, not an audit activity name. `microsoft.directory/groups/members/update` excludes role-assignable groups; those require separate `groupsAssignableToRoles` authority. The sample illustrates `Add member to group`. Dynamic membership is governed by rules rather than manual additions.

### Security Context

Unauthorized membership changes can confer additional cloud roles (contextual `T1098.003`), depending on the group’s actual assignments. A group name does not prove privileged access, and ownership is not equivalent to membership.

### Log Source

Microsoft Entra directory audit logs (`category: GroupManagement`), illustrated with `activityDisplayName: Add member to group`. The catalog title is a permission label. Match target IDs and `result`; Microsoft Graph-style JSON and Azure Monitor `AuditLogs` exports use different wrappers and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Recorded Entra group-membership activity (`Add member to group`). |
| `initiatedBy.user.userPrincipalName` | Actor adding the group member (flag self-addition or unexpected group owners). |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Stable object IDs of the added principal (`User` / `ServicePrincipal`) and target `Group`; inspect `type` rather than assuming array order. |
| `targetResources[].modifiedProperties` | Captures `Group.DisplayName` and `Group.ObjectId`; exact serialization needs captured-log validation. |
| `correlationId` | Correlates group addition with preceding group ownership changes or subsequent resource access. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Confirm group type, membership mode, `isAssignableToRole`, and the exact added or removed object IDs.
3. Review actual resource-role assignments, [direct directory roles](/events/azure-add-member-to-role/), and active versus eligible access; do not infer an Entra administrator role from the group name.
4. Verify initiating authority and check for preceding [group ownership grants](/events/azure-add-owner-to-group/) rather than assuming how the actor gained permission.

### Sample Event

**Synthetic scenario.** The sample adds Draco to GraphornAdmins. It does not establish that the group is role-assignable or grants Privileged Role Administrator.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000011001000_4F2E7_82119354",
  "category": "GroupManagement",
  "correlationId": "90000000-0000-4000-8000-000011001000",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add member to group",
  "activityDateTime": "2026-04-15T19:08:42.0381729Z",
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
      "modifiedProperties": [
        {
          "displayName": "Group.DisplayName",
          "oldValue": "[]",
          "newValue": "[\"GraphornAdmins\"]"
        },
        {
          "displayName": "Group.ObjectId",
          "oldValue": "[]",
          "newValue": "[\"60000000-0000-4000-8000-000000000001\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"Group.DisplayName, Group.ObjectId\""
        }
      ]
    },
    {
      "id": "60000000-0000-4000-8000-000000000001",
      "displayName": "GraphornAdmins",
      "type": "Group",
      "userPrincipalName": null,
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

- [Microsoft Entra built-in roles and directory permissions reference](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Microsoft Graph: Add group member](https://learn.microsoft.com/en-us/graph/api/group-post-members?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
