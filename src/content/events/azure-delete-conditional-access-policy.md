---
title: Delete Conditional Access Policy
description: "Deletes a Microsoft Entra Conditional Access policy, stopping enforcement and moving it into 30-day soft-delete."
tactics:
  - defense-impairment
techniques:
  - T1556.009
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Conditional Access"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity pass). Sample is synthetic; deleted ConditionalAccessPolicy oldValue serialization awaits lab capture."
---

### Event

Deletes a Microsoft Entra Conditional Access policy, immediately stopping enforcement and moving the policy into Entra's 30-day soft-deleted recycle bin (*Deleted policies*, where it remains recoverable until explicitly hard-deleted or permanently purged after 30 days). Unlike editing a policy to report-only or adding an exclusion (`Update conditional access policy`), deletion immediately strips all grant controls, session controls, location restrictions, and block rules enforced by that policy for every in-scope user and application. Remaining active policies continue to evaluate independently.

### Security Context

Deleting a Conditional Access policy is a direct authentication-defense impairment action (`T1556.009`). Adversaries with Global Administrator or Conditional Access Administrator privileges may delete policies enforcing MFA, legacy authentication blocks, device compliance, or geo-fencing to open persistent access paths or enable password-spray and token-replay attacks from untrusted locations. Policy cleanup and retirement during IAM refactoring also emit this event, though deleting an `enabled` enforcement policy without an approved change ticket is a high-severity signal.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: Conditional Access`, `category: Policy`), with `activityDisplayName: Delete conditional access policy` and `operationType: Delete`. Exported to Azure Monitor Log Analytics (`AuditLogs`) or Graph `directoryAudits`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Identifies policy deletion (`Delete conditional access policy`) as distinct from `Update conditional access policy`. |
| `initiatedBy.user.userPrincipalName` | Actor deleting the policy (or `initiatedBy.app.servicePrincipalId`); verify Conditional Access Administrator or Global Administrator authorization. |
| `initiatedBy.user.ipAddress` | Source IP of the actor; correlate with recent sign-in logs. |
| `targetResources[].id` | Deleted Conditional Access policy GUID paired with `targetResources[].displayName`. |
| `targetResources[].modifiedProperties` | Captures `ConditionalAccessPolicy` `oldValue` JSON showing the prior `state` (`enabled` vs. `disabled`), scope, and grant controls before deletion (`newValue` is `null`). |
| `correlationId` | Correlates deletion with companion policy edits, named-location changes, or subsequent sign-ins that now succeed without MFA. |

### What to Investigate

1. Confirm `result == "success"` and inspect `targetResources[].modifiedProperties` `oldValue` to determine whether the deleted policy was actively `enabled` and what controls (`mfa`, `block`, `compliantDevice`) and roles it enforced.
2. Verify change authorization with the initiating actor and check companion [Conditional Access updates](/events/azure-update-conditional-access-policy/), [named location modifications](/events/azure-update-named-location/), or [per-user MFA disablement](/events/azure-disable-strong-authentication/).
3. Review [interactive user sign-ins](/events/azure-entra-signinlogs-interactive/) immediately following the deletion for logins by previously blocked regions, non-compliant devices, or accounts authenticating without MFA.
4. Restore the policy from IaC/backup (or Entra Conditional Access soft-delete/export snapshots if maintained) and revoke suspicious sessions if unauthorized.

### Sample Event

**Synthetic scenario.** The sample records the deletion of an actively enabled Conditional Access policy (`CA002 - Block Legacy Authentication`) by Draco Malfoy.

Exact field presence, `oldValue` JSON completeness, and Graph versus Azure Monitor `AuditLogs` wrappers remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000200000061_9D4A2_55129803",
  "category": "Policy",
  "correlationId": "90000000-0000-4000-8000-000200000061",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Delete conditional access policy",
  "activityDateTime": "2026-04-15T18:16:12.5019284Z",
  "loggedByService": "Conditional Access",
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
      "id": "60000000-0000-4000-8000-000011101102",
      "displayName": "CA002 - Block Legacy Authentication",
      "type": "Policy",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "ConditionalAccessPolicy",
          "oldValue": "{\"id\":\"60000000-0000-4000-8000-000011101102\",\"displayName\":\"CA002 - Block Legacy Authentication\",\"state\":\"enabled\",\"conditions\":{\"clientAppTypes\":[\"exchangeActiveSync\",\"other\"],\"users\":{\"includeUsers\":[\"All\"]},\"applications\":{\"includeApplications\":[\"All\"]}},\"grantControls\":{\"operator\":\"OR\",\"builtInControls\":[\"block\"]}}",
          "newValue": null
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
- [Microsoft Graph: conditionalAccessPolicy delete](https://learn.microsoft.com/en-us/graph/api/conditionalaccesspolicy-delete?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1556.009](https://attack.mitre.org/techniques/T1556/009/)
