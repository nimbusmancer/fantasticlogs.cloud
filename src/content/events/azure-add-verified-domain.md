---
title: Add Verified Domain
description: "Records a domain becoming verified in a Microsoft Entra tenant."
tactics:
  - defense-impairment
  - privilege-escalation
techniques:
  - T1484.002
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; targetResources ordering and modifiedProperties serialization await lab capture."
---

### Event

Records verified-domain state, rather than merely initiating domain addition. Verification establishes domain ownership through the supported DNS verification process. Managed versus Federated authentication is separate configuration; the sample shows `Managed`.

### Security Context

Unexpected domain verification merits investigation as a prerequisite step for domain trust modification and backdoor federation (contextual `T1484.002`), where an attacker adds an attacker-controlled custom domain to a tenant before configuring federated authentication (for example, to mint arbitrary SAML tokens or spoof UPN suffixes). Verification with `Managed` authentication alone is not yet a federation-trust change or proof of forged SAML tokens; approved custom-domain onboarding is routine.

### Log Source

Microsoft Entra directory audit logs (`category: DirectoryManagement`). Standard two-step custom domain onboarding in the Entra admin center and via `POST /domains/{id}/verify` logs `Add unverified domain` followed by **`Verify domain`** (or `Verify email verified domain`), while narrower/legacy flows emit **`Add verified domain`** (shown in the sample). Alert on `OperationName in ("Verify domain", "Add verified domain", "Verify email verified domain")` in Log Analytics `AuditLogs` rather than matching `Add verified domain` alone. Match target IDs and `result`, not a display name alone; Microsoft Graph-style JSON and Azure Monitor `AuditLogs` exports use different wrappers and casing.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `initiatedBy.user.userPrincipalName` | Administrator completing domain verification (requires Domain Name Administrator or Global Administrator); verify authority independently. |
| `initiatedBy.user.ipAddress` | Source IP recorded for the initiating actor; correlate with Entra sign-in logs. |
| `targetResources[].id` | Verified custom domain name (`partners.fantasticlogs.cloud`). |
| `targetResources[].modifiedProperties` | Captures `DomainName`, `IsVerified`, `AuthenticationType` (`Managed` vs. `Federated`), and `IsDefault` where present. |
| `result` | Recorded outcome (`success` or `failure`) alongside `resultReason`. |
| `correlationId` | Correlates domain verification with subsequent `Update domain` or `Set federation settings on domain` events. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved change ticket.
2. Verify domain ownership and the approved tenant onboarding request, checking for preceding `Add unverified domain` and companion `Verify domain` / `Verify email verified domain` records.
3. Inspect actual domain authentication settings and monitor closely for subsequent [federation configuration changes](/events/azure-set-federation-settings-on-domain/) (`Set federation settings on domain`, `Set domain authentication`) or [federated workload trusts](/events/azure-add-federated-identity-credential/).
4. Correlate [new user creation](/events/azure-add-user/) under the new domain suffix and sign-ins. Do not infer a DNS record type, an earlier event, or tenant-wide impersonation from this record alone.

### Sample Event

**Synthetic scenario.** The sample shows a domain becoming verified with Managed authentication. It does not prove a specific DNS verification path or any federation change.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000001101101_3A8C1_72584931",
  "category": "DirectoryManagement",
  "correlationId": "90000000-0000-4000-8000-000001101101",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add verified domain",
  "activityDateTime": "2026-04-15T11:32:18.5072194Z",
  "loggedByService": "Core Directory",
  "operationType": "Update",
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
      "id": "partners.fantasticlogs.cloud",
      "displayName": "partners.fantasticlogs.cloud",
      "type": "Domain",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "DomainName",
          "oldValue": "[]",
          "newValue": "[\"partners.fantasticlogs.cloud\"]"
        },
        {
          "displayName": "IsVerified",
          "oldValue": "[false]",
          "newValue": "[true]"
        },
        {
          "displayName": "AuthenticationType",
          "oldValue": "[]",
          "newValue": "[\"Managed\"]"
        },
        {
          "displayName": "IsDefault",
          "oldValue": "[]",
          "newValue": "[false]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"DomainName, IsVerified, AuthenticationType, IsDefault\""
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

- [Microsoft Graph: Verify domain](https://learn.microsoft.com/en-us/graph/api/domain-verify?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Microsoft Graph: directoryAudit resource type](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
