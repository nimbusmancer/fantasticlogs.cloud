---
title: Update Role Setting In PIM
description: "Modifies Privileged Identity Management (PIM) activation, assignment, approval, MFA, or alert notification rules for a Microsoft Entra ID role."
tactics:
  - defense-impairment
  - privilege-escalation
techniques:
  - T1484
  - T1556.006
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "PIM"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; PIM role-setting modifiedProperties rule-key serialization awaits lab capture."
---

### Event

Changes the Privileged Identity Management (PIM) policy governing how a Microsoft Entra ID role can be assigned or activated. Editable settings include requiring MFA or Conditional Access authentication context on activation, requiring peer approval, maximum activation duration, allowing permanent active assignments, justification/ticketing requirements, and email alerts sent to administrators on activation or assignment.

### Security Context

Weakening PIM role settings modifies tenant privileged-access governance policies (`T1484`) and can remove MFA-on-activation requirements (`T1556.006`). An attacker who briefly holds Privileged Role Administrator or Global Administrator access can disable activation approval, remove MFA-on-activation, suppress email notifications, extend maximum activation duration, or allow permanent active assignments so that subsequent activations or backdoor role grants occur quietly without alerting defenders. Legitimate IAM governance tuning generates the same event, so always inspect the exact rule diff in `modifiedProperties`.

### Log Source

Microsoft Entra directory audit logs (`loggedByService: PIM`, `category: RoleManagement`), with `activityDisplayName: Update role setting in PIM` and `operationType: Update`. Exported to Azure Monitor Log Analytics (`AuditLogs`) or Graph `directoryAudits`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Identifies modifications to PIM governance rules (`Update role setting in PIM`). |
| `initiatedBy.user.userPrincipalName` | Actor modifying the PIM policy; verify Privileged Role Administrator or Global Administrator approval. |
| `initiatedBy.user.ipAddress` | Source IP initiating the policy edit; correlate with Entra sign-in logs. |
| `targetResources[].displayName` | Targeted Entra directory role whose PIM guardrails were changed (`type: Role`). |
| `targetResources[].modifiedProperties` | Before/after rule values such as `ApprovalRule`, `MfaRule`, `NotificationRule`, `ExpirationRule`, and `TicketingRule`. |
| `correlationId` | Correlates guardrail weakening with subsequent role eligibility grants or silent role activations. |

### What to Investigate

1. Diff `oldValue` versus `newValue` in `targetResources[].modifiedProperties` to identify weakened controls: approval disabled, MFA requirement dropped, alert recipients removed, or permanent active assignments newly allowed.
2. Confirm the change against an approved IAM governance ticket and verify the actor's recent [interactive sign-in](/events/azure-entra-signinlogs-interactive/) context.
3. Check for immediate follow-on [PIM eligibility grants](/events/azure-add-eligible-member-to-role-in-pim-completed/), [PIM role activations](/events/azure-pim-role-activation-completed/), or [direct role assignments](/events/azure-add-member-to-role/) taking advantage of the relaxed settings.
4. Restore hardened PIM defaults (MFA + approval + alerting + bounded duration) if unauthorized.

### Sample Event

**Synthetic scenario.** The sample weakens the PIM settings for Global Administrator by disabling peer approval (`ApprovalRule`), turning off MFA on activation (`MfaRule`), and suppressing activation alert notifications to security admins (`NotificationRule`).

Exact field presence, rule-name keys inside `modifiedProperties`, and JSON string quoting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000200000081_1E8D4_62189034",
  "category": "RoleManagement",
  "correlationId": "90000000-0000-4000-8000-000200000081",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Update role setting in PIM",
  "activityDateTime": "2026-04-15T18:20:14.7731904Z",
  "loggedByService": "PIM",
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
      "id": "50000000-0000-4000-8000-000000000001",
      "displayName": "Global Administrator",
      "type": "Role",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "ApprovalRule",
          "oldValue": "\"{\\\"Enabled\\\":true,\\\"Approvers\\\":[\\\"secops-approvers@fantasticlogs.cloud\\\"]}\"",
          "newValue": "\"{\\\"Enabled\\\":false,\\\"Approvers\\\":[]}\""
        },
        {
          "displayName": "MfaRule",
          "oldValue": "\"{\\\"Enabled\\\":true}\"",
          "newValue": "\"{\\\"Enabled\\\":false}\""
        },
        {
          "displayName": "NotificationRule",
          "oldValue": "\"{\\\"NotificationLevel\\\":\\\"All\\\",\\\"AdditionalRecipients\\\":[\\\"soc@fantasticlogs.cloud\\\"]}\"",
          "newValue": "\"{\\\"NotificationLevel\\\":\\\"Critical\\\",\\\"AdditionalRecipients\\\":[]}\""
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

- [Microsoft Entra PIM: Configure Microsoft Entra role settings](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-change-default-settings)
- [Microsoft Entra PIM: View audit history for Microsoft Entra roles](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-use-audit-log)
- [MITRE ATT&CK T1484](https://attack.mitre.org/techniques/T1484/)
- [MITRE ATT&CK T1556.006](https://attack.mitre.org/techniques/T1556/006/)
