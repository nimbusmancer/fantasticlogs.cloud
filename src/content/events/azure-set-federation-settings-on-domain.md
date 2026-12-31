---
title: Set Federation Settings On Domain
description: "Converts a Microsoft Entra ID verified domain to federated authentication or modifies its SAML/WS-Fed Identity Provider and token-signing certificate settings."
tactics:
  - defense-impairment
  - privilege-escalation
  - persistence
techniques:
  - T1484.002
  - T1556
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Federation"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Graph signIn & Entra audit activities docs; MITRE ATT&CK v19.1). Sample is synthetic; Entra Audit modifiedProperties keys for Set domain authentication and Set federation settings on domain await lab capture."
---

### Event

Configures or alters federation settings on a verified Microsoft Entra ID domain. Converting a cloud-managed domain to federated (`Set domain authentication`) or updating an existing federated domain's IdP issuer URI, passive sign-in endpoint, or token-signing certificate (`Set federation settings on domain`) delegates authentication trust for users in that domain to an external Identity Provider (SAML 2.0 or WS-Federation).

### Security Context

This is one of the highest-impact tenant-takeover and backdoor persistence primitives in Microsoft Entra ID (`T1484.002`, `T1556`, commonly known as a federated backdoor or Golden SAML / rogue IdP attack). A Global Administrator or Domain Name Administrator who registers an attacker-controlled `IssuerUri` and `SigningCertificate` can forge SAML assertions to impersonate any cloud or hybrid user in the federated domain—and if `FederatedIdpMfaBehavior` trusts IdP MFA claims, bypass Microsoft Entra MFA entirely. Planned migrations to AD FS, Okta, or Ping Identity and scheduled token-signing certificate rollovers generate the same audit events, so every occurrence outside a tracked IdP change window requires urgent verification.

### Log Source

Microsoft Entra directory audit logs (`category: DirectoryManagement`, `loggedByService: Core Directory`). Converting a domain from managed to federated records `activityDisplayName: Set domain authentication`, while editing federation metadata on an already-federated domain records `activityDisplayName: Set federation settings on domain`. Monitor both activity names in `AuditLogs` (Sentinel) and Graph `directoryAudits`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Distinguishes initial domain federation conversion (`Set domain authentication`) from modifications to an existing IdP (`Set federation settings on domain`). |
| `initiatedBy.user.userPrincipalName` | Actor modifying domain trust (or `initiatedBy.app.servicePrincipalId`); confirm Global Administrator or Domain Name Administrator authority. |
| `initiatedBy.user.ipAddress` | Source IP initiating the federation change; correlate with interactive sign-ins. |
| `targetResources[].displayName` | Targeted verified custom domain name (`type: Domain`). |
| `targetResources[].modifiedProperties` | Captures `LiveType` (`Managed` vs. `Federated`), `IssuerUri`, `PassiveLogOnUri`, `SigningCertificate`, and `FederatedIdpMfaBehavior` changes. |
| `correlationId` | Correlates federation changes with preceding domain verification or immediate federated user sign-ins. |

### What to Investigate

1. Treat any unplanned `Set domain authentication` or `Set federation settings on domain` event as a potential critical tenant compromise; validate against an approved IAM change ticket immediately.
2. Inspect `targetResources[].modifiedProperties` for an unfamiliar `IssuerUri`, `PassiveLogOnUri`, newly swapped `SigningCertificate`, or changes to `FederatedIdpMfaBehavior` / `SupportsMfa`.
3. Check for preceding [verified domain additions](/events/azure-add-verified-domain/) (attackers often add and federate a secondary domain they control to avoid disrupting existing users) and review [cross-tenant access policy updates](/events/azure-update-cross-tenant-access-policy/).
4. Audit subsequent [interactive sign-ins](/events/azure-entra-signinlogs-interactive/) filtering on `TokenIssuerType == "ADFederationServices"` and/or `IncomingTokenType in~ ("saml11", "saml20")` (alongside inspecting `Status.additionalDetails` / `AuthenticationDetails` for external IdP MFA claim satisfaction) for targeted high-privilege accounts.

### Sample Event

**Synthetic scenario.** The sample records converting `fantasticlogs.cloud` from managed to federated authentication (`Set domain authentication`) with an illustrative external `IssuerUri` and `SigningCertificate` change.

Exact field presence, `modifiedProperties` attribute naming, and certificate representation remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000200000041_4A9C1_82104511",
  "category": "DirectoryManagement",
  "correlationId": "90000000-0000-4000-8000-000200000041",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Set domain authentication",
  "activityDateTime": "2026-04-15T18:10:04.2291843Z",
  "loggedByService": "Core Directory",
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
      "id": null,
      "displayName": "fantasticlogs.cloud",
      "type": "Domain",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "LiveType",
          "oldValue": "[\"Managed\"]",
          "newValue": "[\"Federated\"]"
        },
        {
          "displayName": "IssuerUri",
          "oldValue": "[]",
          "newValue": "[\"https://idp.malfoy-federation.example/adfs/services/trust\"]"
        },
        {
          "displayName": "PassiveLogOnUri",
          "oldValue": "[]",
          "newValue": "[\"https://idp.malfoy-federation.example/adfs/ls/\"]"
        },
        {
          "displayName": "FederationBrandName",
          "oldValue": "[]",
          "newValue": "[\"FantasticLogs Federated IdP\"]"
        },
        {
          "displayName": "SigningCertificate",
          "oldValue": "[]",
          "newValue": "[\"MIID0zCCArugAwIBAgIQExampleSyntheticCertNotValidForTrust0001\"]"
        }
      ]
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

- [Microsoft Graph: domain update federationConfiguration](https://learn.microsoft.com/en-us/graph/api/internaldomainfederation-update?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
- [MITRE ATT&CK T1556](https://attack.mitre.org/techniques/T1556/)
