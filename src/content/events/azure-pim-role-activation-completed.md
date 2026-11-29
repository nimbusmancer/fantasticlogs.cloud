---
title: Add Member To Role Completed (PIM Activation)
description: "Records completion of a Privileged Identity Management (PIM) just-in-time role activation in Microsoft Entra ID."
tactics:
  - privilege-escalation
techniques:
  - T1098.003
  - T1548
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "PIM"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; PIM activation modifiedProperties and resultReason justification formatting await lab capture."
---

### Event

Records that an eligible principal completed just-in-time activation of a Microsoft Entra ID directory role through Privileged Identity Management (PIM). Unlike eligibility assignment (`Add eligible member to role in PIM completed`), this event marks the exact moment the user acquires active privileged permissions for the configured activation window (for example, 1 to 8 hours).

### Security Context

Monitoring PIM activations is vital for spotting compromised eligible administrator accounts elevating into active Global Administrator, Privileged Role Administrator, or Application Administrator roles (`T1098.003`, `T1548`). Even when an organization enforces zero standing access with PIM, an attacker who compromises an eligible user's session or MFA can self-activate roles that do not require dual approval—or weaken the role's PIM settings first. Routine break-glass and maintenance elevations generate this event constantly; high-signal anomalies include off-hours activations, activations immediately following a new eligibility grant or PIM policy weakening, vague/placeholder justifications, and activations from unfamiliar IPs.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: PIM`, `category: RoleManagement`), with `activityDisplayName: Add member to role completed (PIM activation)`. Paired request/approval events (`Add member to role requested (PIM activation)`, `Request approved`) and subsequent expiration (`Remove member from role completed (PIM activation expired)`) share the PIM workflow context.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Confirms completed JIT elevation (`Add member to role completed (PIM activation)`) rather than a pending or denied request. |
| `initiatedBy.user.userPrincipalName` | Principal activating the role (when self-activated, matches the target user); verify against approved ticket/on-call schedule. |
| `targetResources[].displayName` | Identifies the activated directory role (`type: Role`) and target user (`type: User`) across the `targetResources` array. |
| `targetResources[].modifiedProperties` | Captures `Role.DisplayName`, `Role.TemplateId`, `Assignment.Scope`, `Assignment.StartTime`, and `Assignment.ExpirationTime`. |
| `resultReason` | Frequently records the user-supplied activation justification string and ticket number where configured. |
| `correlationId` | Correlates the activation with preceding PIM approval records and immediately following privileged directory changes. |

### What to Investigate

1. Validate the activation justification (`resultReason`) and ticket reference against an approved change or incident ticket, and confirm whether the activation was preceded by a recent [PIM eligibility grant](/events/azure-add-eligible-member-to-role-in-pim-completed/) or [PIM role setting weakening](/events/azure-update-role-setting-in-pim/).
2. Inspect the activating user's [interactive sign-ins](/events/azure-entra-signinlogs-interactive/) just before activation to verify source IP, device compliance, and whether MFA authentication context was freshly satisfied.
3. Audit every Entra directory and Azure ARM action performed by the user during the active window (`Assignment.StartTime` through `Assignment.ExpirationTime`), especially [direct role assignments](/events/azure-add-member-to-role/), [Conditional Access modifications](/events/azure-update-conditional-access-policy/), and application credential additions.
4. Confirm the role deactivated as scheduled (`Remove member from role completed (PIM activation expired)`) and did not leave standing persistence behind.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy completing a 4-hour PIM activation of the Global Administrator role with a generic justification string.

Exact field presence, `targetResources` element ordering, and `resultReason` justification formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000200000071_6F2B8_90314472",
  "category": "RoleManagement",
  "correlationId": "90000000-0000-4000-8000-000200000071",
  "result": "success",
  "resultReason": "Urgent tenant troubleshooting",
  "activityDisplayName": "Add member to role completed (PIM activation)",
  "activityDateTime": "2026-04-15T18:24:09.3184021Z",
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
      "id": "50000000-0000-4000-8000-000000000001",
      "displayName": "Global Administrator",
      "type": "Role",
      "userPrincipalName": null,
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
          "displayName": "Assignment.Scope",
          "oldValue": "[]",
          "newValue": "[\"/\"]"
        },
        {
          "displayName": "Assignment.StartTime",
          "oldValue": "[]",
          "newValue": "[\"2026-04-15T18:24:09Z\"]"
        },
        {
          "displayName": "Assignment.ExpirationTime",
          "oldValue": "[]",
          "newValue": "[\"2026-04-15T22:24:09Z\"]"
        }
      ]
    },
    {
      "id": "30000000-0000-4000-8000-001010011010",
      "displayName": "Draco Malfoy",
      "type": "User",
      "userPrincipalName": "draco@fantasticlogs.cloud",
      "groupType": null,
      "modifiedProperties": []
    }
  ],
  "additionalDetails": [
    {
      "key": "StartTime",
      "value": "2026-04-15T18:24:09Z"
    },
    {
      "key": "ExpirationTime",
      "value": "2026-04-15T22:24:09Z"
    }
  ]
}
```

### Sources

- [Microsoft Entra PIM: View audit history for Microsoft Entra roles](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-use-audit-log)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1548](https://attack.mitre.org/techniques/T1548/)
