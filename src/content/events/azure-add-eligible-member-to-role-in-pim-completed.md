---
title: Add Eligible Member To Role In PIM Completed
description: "Records completed creation of PIM role eligibility."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; PIM modifiedProperties naming and loggedByService serialization await lab capture."
---

### Event

Creates eligibility for a Microsoft Entra role rather than an active role assignment. Permanent eligibility has no scheduled end, but activation remains subject to configured requirements such as approval, MFA, justification, and activation duration. Confirm role scope and schedule from PIM records.

### Security Context

Unauthorized eligibility can support persistent or elevated access (`T1098.003`). Normal privileged-access administration uses the same workflow. Azure [elevateAccess](/events/azure-microsoft-authorization-elevateaccess-action/) does not grant Privileged Role Administrator or Global Administrator in Entra, and eligibility does not prove activation or administrative use.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: PIM`, `category: RoleManagement`). The sample uses `activityDisplayName: Add eligible member to role in PIM completed (permanent)`. Match target IDs and `result`, not a display name alone; Microsoft Graph-style JSON and Azure Monitor `AuditLogs` exports use different wrappers and casing. Preserve PIM completion versus request/activation distinctions and permanent versus timebound suffixes (for example, `Add eligible member to role in PIM completed (timebound)` and `Add member to role completed (PIM activation)`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Distinguishes completed eligibility assignment (`permanent` vs. `timebound`) from requests, approvals, and activations. |
| `initiatedBy.user.userPrincipalName` | Administrator granting PIM eligibility; check for self-assignment or unapproved actors. |
| `targetResources[].id` | Identifies the recipient principal and target directory role by stable object IDs. |
| `targetResources[].modifiedProperties` | Captures `Role.DisplayName`, `Role.TemplateId`, `Assignment.Scope`, `Assignment.Type`, and `Assignment.IsPermanent` where recorded. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Correlates PIM request, approval, completion, and subsequent activation audit records. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved change ticket.
2. Verify assignment approval and the actor’s actual directory-role authority (for example, Privileged Role Administrator or Global Administrator).
3. Resolve the role definition, target principal, scope (`/` tenant-wide vs. administrative unit), eligibility schedule, and activation policy.
4. Correlate later [PIM activation events](/events/azure-pim-role-activation-completed/), [PIM role-setting changes](/events/azure-update-role-setting-in-pim/), [direct role assignments](/events/azure-add-member-to-role/), and privileged actions; permanent eligibility is not a permanently active role.

### Sample Event

**Synthetic scenario.** The illustrative event records permanent Global Administrator eligibility for Draco. It does not establish prior elevation, activation, or successful privileged operations.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000001100101_2B7E5_60718244",
  "category": "RoleManagement",
  "correlationId": "90000000-0000-4000-8000-000001100101",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add eligible member to role in PIM completed (permanent)",
  "activityDateTime": "2026-04-15T18:21:33.0884712Z",
  "loggedByService": "PIM",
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
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "Role.DisplayName",
          "oldValue": "[]",
          "newValue": "[\"Global Administrator\"]"
        },
        {
          "displayName": "Role.TemplateId",
          "oldValue": "[]",
          "newValue": "[\"62e90394-69f5-4237-9190-012177145e10\"]"
        },
        {
          "displayName": "Role.ObjectId",
          "oldValue": "[]",
          "newValue": "[\"50000000-0000-4000-8000-000000000001\"]"
        },
        {
          "displayName": "Member.Type",
          "oldValue": "[]",
          "newValue": "[\"User\"]"
        },
        {
          "displayName": "Assignment.Scope",
          "oldValue": "[]",
          "newValue": "[\"/\"]"
        },
        {
          "displayName": "Assignment.Type",
          "oldValue": "[]",
          "newValue": "[\"Eligible\"]"
        },
        {
          "displayName": "Assignment.AssignmentState",
          "oldValue": "[]",
          "newValue": "[\"Eligible\"]"
        },
        {
          "displayName": "Assignment.IsPermanent",
          "oldValue": "[]",
          "newValue": "[true]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"Role.DisplayName, Role.TemplateId, Role.ObjectId, Member.Type, Assignment.Scope, Assignment.Type, Assignment.AssignmentState, Assignment.IsPermanent\""
        }
      ]
    },
    {
      "id": "50000000-0000-4000-8000-000000000001",
      "displayName": "Global Administrator",
      "type": "Role",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": []
    }
  ],
  "additionalDetails": [
    {
      "key": "RequestType",
      "value": "AdminAdd"
    },
    {
      "key": "User-Agent",
      "value": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)"
    }
  ]
}
```

### Sources

- [Microsoft Entra PIM: Assign Microsoft Entra roles](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-add-role-to-user)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
