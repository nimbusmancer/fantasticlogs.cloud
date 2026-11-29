---
title: Update Conditional Access Policy
description: "Updates an existing Microsoft Entra Conditional Access policy."
tactics:
  - defense-impairment
techniques:
  - T1556.009
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; ConditionalAccessPolicy modifiedProperties JSON serialization awaits lab capture."
---

### Event

Changes Conditional Access policy assignments, conditions, grant/session controls, or state. An exclusion removes a user from this policy’s scope, not from every authentication requirement. All other applicable enabled policies and service requirements still matter; report-only and disabled policies have different effects.

### Security Context

Unauthorized exclusions, state downgrades (`enabled` → `disabled` / `enabledForReportingButNotEnforced`), or weakened grant controls modify authentication defenses (`T1556.009`). Approved emergency-access design and policy maintenance can produce similar changes. A policy name or one exclusion does not prove password-only access or a successful sign-in.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: Conditional Access`, `category: Policy`), illustrated with `activityDisplayName: Update conditional access policy`. Match `result`, actor, and target IDs. Microsoft Graph-style exports and Azure Monitor `AuditLogs` wrappers differ; exact modified-property and `additionalDetails` serialization still needs captured-log validation.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Conditional Access modification (`Update conditional access policy` vs. `Delete conditional access policy`). |
| `initiatedBy.user.userPrincipalName` | Actor modifying the policy; verify Conditional Access Administrator or Global Administrator authority. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Modified policy GUID paired with `targetResources[].displayName`. |
| `targetResources[].modifiedProperties` | Full before/after `ConditionalAccessPolicy` JSON (`oldValue` vs. `newValue`); diff `state`, `excludeUsers`, `excludeGroups`, `excludeLocations`, and `grantControls`. |
| `correlationId` | Correlates policy modification with companion named-location updates or subsequent sign-ins. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved change ticket.
2. Compare full `oldValue` vs. `newValue` policy JSON, including `state`, included roles, applications, exclusions, and grant/session controls.
3. Verify approval and check companion [policy deletions](/events/azure-delete-conditional-access-policy/), [named location updates](/events/azure-update-named-location/), or [per-user MFA disablement](/events/azure-disable-strong-authentication/).
4. Correlate [interactive sign-in](/events/azure-entra-signinlogs-interactive/) Conditional Access evaluation results (`conditionalAccessStatus`) and authentication details before claiming MFA bypass.

### Sample Event

**Synthetic scenario.** The sample adds Draco to excludeUsers while retaining an existing exclusion. It shows one policy edit, not a sign-in or removal of every MFA requirement.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000100011110_8F3D9_71022874",
  "category": "Policy",
  "correlationId": "90000000-0000-4000-8000-000100011110",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Update conditional access policy",
  "activityDateTime": "2026-04-15T18:14:55.4128088Z",
  "loggedByService": "Conditional Access",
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
      "id": "60000000-0000-4000-8000-000011101100",
      "displayName": "CA001 - Require MFA for all admins",
      "type": "Policy",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "ConditionalAccessPolicy",
          "oldValue": "{\"id\":\"60000000-0000-4000-8000-000011101100\",\"displayName\":\"CA001 - Require MFA for all admins\",\"state\":\"enabled\",\"conditions\":{\"users\":{\"includeRoles\":[\"62e90394-69f5-4237-9190-012177145e10\",\"e8611ab8-c189-46e8-94e1-60213ab1f814\",\"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3\",\"fe930be7-5e62-47db-91af-98c3a49a38b1\"],\"excludeUsers\":[\"30000000-0000-4000-8000-000000000001\"]},\"applications\":{\"includeApplications\":[\"All\"]}},\"grantControls\":{\"operator\":\"OR\",\"builtInControls\":[\"mfa\"]}}",
          "newValue": "{\"id\":\"60000000-0000-4000-8000-000011101100\",\"displayName\":\"CA001 - Require MFA for all admins\",\"state\":\"enabled\",\"conditions\":{\"users\":{\"includeRoles\":[\"62e90394-69f5-4237-9190-012177145e10\",\"e8611ab8-c189-46e8-94e1-60213ab1f814\",\"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3\",\"fe930be7-5e62-47db-91af-98c3a49a38b1\"],\"excludeUsers\":[\"30000000-0000-4000-8000-000000000001\",\"30000000-0000-4000-8000-001010011010\"]},\"applications\":{\"includeApplications\":[\"All\"]}},\"grantControls\":{\"operator\":\"OR\",\"builtInControls\":[\"mfa\"]}}"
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

- [Microsoft Entra: What is Conditional Access?](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-policies)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1556.009](https://attack.mitre.org/techniques/T1556/009/)
