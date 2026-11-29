---
title: Add Member To Role
description: "Adds a principal to a Microsoft Entra directory role."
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

Records a directory role membership assignment. Eligible role-assignable groups can also receive directory roles. Directory roles govern Entra administration and are separate from Azure resource RBAC. Determine assignment scope and lifetime from the actual assignment/PIM records rather than the activity name alone.

### Security Context

Unauthorized role grants can elevate or retain privileges (`T1098.003`). Legitimate administration produces the same event. A high-impact role warrants prompt verification, but the event alone does not establish compromise or a universal incident severity.

### Log Source

Microsoft Entra directory audit logs with `activityDisplayName: Add member to role` and `category: RoleManagement`. Check `result`/`resultReason` and correlate stable object IDs. The sample uses Microsoft Graph `directoryAudit`-style JSON; Azure Monitor `AuditLogs` exports use different field names and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Assigning identity (or `initiatedBy.app.servicePrincipalId` for workload grants); verify authority independently. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the assigning identity; correlate with Entra sign-in logs. |
| `targetResources[].id` | Assigned principal object ID and directory role instance ID; check `type` rather than assuming array order. |
| `targetResources[].modifiedProperties` | Captures `Role.DisplayName`, `Role.TemplateId`, and `Role.ObjectId`; the role instance ID and built-in template ID are not interchangeable. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Links this role grant with companion PIM activation, group, or sign-in events. |

### What to Investigate

1. Confirm the recorded outcome and match the initiating identity, target, and timing to an approved change.
2. Resolve the exact principal, role definition, and approved justification.
3. Check scope, active versus [PIM eligible state](/events/azure-add-eligible-member-to-role-in-pim-completed/), expiration, and associated PIM approvals/activation records.
4. Correlate subsequent administrative activity and check for [Azure RBAC elevation](/events/azure-microsoft-authorization-elevateaccess-action/). A Global Administrator directory role does not itself equal Azure subscription Owner.

### Sample Event

**Synthetic scenario.** A successful event illustrates assigning Global Administrator to Draco. The role instance ID is distinct from its built-in template ID; the actor’s prior role and subsequent actions are not shown.

Exact field presence, target ordering, modified-property names, and payload serialization remain unverified against captured logs. Treat these examples as illustrations, not guaranteed schemas or complete change histories.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000000000001_F1A2B_398214567",
  "category": "RoleManagement",
  "correlationId": "90000000-0000-4000-8000-000000000001",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add member to role",
  "activityDateTime": "2026-04-15T13:42:11Z",
  "loggedByService": "Core Directory",
  "operationType": "Assign",
  "initiatedBy": {
    "user": {
      "id": "30000000-0000-4000-8000-000000000001",
      "displayName": "Hermione Granger",
      "userPrincipalName": "hermione@fantasticlogs.cloud",
      "ipAddress": "198.51.100.42"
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
          "displayName": "Role.DisplayName",
          "oldValue": null,
          "newValue": "\"Global Administrator\""
        },
        {
          "displayName": "Role.TemplateId",
          "oldValue": null,
          "newValue": "\"62e90394-69f5-4237-9190-012177145e10\""
        },
        {
          "displayName": "Role.ObjectId",
          "oldValue": null,
          "newValue": "\"50000000-0000-4000-8000-000000000001\""
        }
      ]
    },
    {
      "id": "50000000-0000-4000-8000-000000000001",
      "displayName": "Global Administrator",
      "type": "Role",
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

- [Microsoft Graph: Add directoryRole member](https://learn.microsoft.com/en-us/graph/api/directoryrole-post-members?view=graph-rest-1.0)
- [Microsoft Entra built-in roles reference](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
