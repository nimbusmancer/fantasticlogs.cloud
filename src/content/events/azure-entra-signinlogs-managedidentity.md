---
title: Entra ID Managed Identity Sign-In (AADManagedIdentitySignInLogs)
description: "Records token acquisition by an Azure system-assigned or user-assigned Managed Identity via IMDS or Azure runtime identity endpoints."
tactics:
  - credential-access
  - stealth
  - privilege-escalation
techniques:
  - T1552.005
  - T1528
  - T1078.004
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Sign-In Logs", "Managed Identity"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn AADManagedIdentitySignInLogs & StorageBlobLogs table schemas; MITRE ATT&CK v19.1). Sample is synthetic; Diagnostic Settings ManagedIdentitySignInLogs JSON nesting and Azure infrastructure IP attribution await lab capture."
---

### Event

Records an authentication event where an Azure resource—such as a Virtual Machine, Function App, App Service, Logic App, Automation Account, or AKS workload—requests an Entra ID access token for its attached system-assigned or user-assigned Managed Identity (typically via Azure Instance Metadata Service at `169.254.169.254` or the platform `IDENTITY_ENDPOINT`).

### Security Context

Managed Identities eliminate static secrets, but attackers who achieve code execution, SSRF, or control-plane write access on a resource routinely harvest Managed Identity tokens from Azure IMDS (`169.254.169.254`, `T1552.005`, `T1528`) or attach a privileged user-assigned identity to an attacker-controlled resource to escalate privileges and blend in with native workloads (`T1078.004`). Because `AADManagedIdentitySignInLogs` captures token *issuance* (which occurs from Azure's host/fabric infrastructure rather than the attacker's external IP), a token stolen via IMDS and replayed from an external attacker IP will show an Azure IP here—making correlation of `uniqueTokenIdentifier` (`uti`) against downstream ARM and Microsoft Graph logs (and `servicePrincipalId` against `StorageBlobLogs` `RequesterObjectId` and Key Vault logs) critical. Unexpected target `resourceId` requests (for example, a VM Managed Identity suddenly requesting a Microsoft Graph or Key Vault token for the first time) are high-fidelity abuse indicators.

### Log Source

Microsoft Entra ID Managed Identity Sign-in Logs (`category: ManagedIdentitySignInLogs`), exported via Entra Diagnostic Settings (requires Entra ID P1/P2 licensing) to Log Analytics (`AADManagedIdentitySignInLogs` table), Storage, or Event Hubs. Must be explicitly enabled in Entra Diagnostic Settings; this stream is separate from `SigninLogs` and `AADServicePrincipalSignInLogs`. **Log Analytics schema note:** JSON `properties.resourceId` flattens to the `ResourceIdentity` column in `AADManagedIdentitySignInLogs` (do not confuse it with the top-level `ResourceId` column).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `category` | Identifies Managed Identity token acquisitions (`ManagedIdentitySignInLogs`) routed to `AADManagedIdentitySignInLogs`. |
| `properties.servicePrincipalId` | Object ID of the Managed Identity's backing service principal; pair with `properties.servicePrincipalName` and `properties.appId`. |
| `properties.resourceId` | Audience requested for the Managed Identity token (`ResourceIdentity` column in Log Analytics `AADManagedIdentitySignInLogs`, e.g., `cfa8b339-82a2-471a-a3c9-0fc0be7a4093` for Azure Key Vault, `797f4846-ba00-4fd7-ba43-dac1f8f63013` for ARM, or `00000003-0000-0000-c000-000000000000` for Graph). |
| `properties.ipAddress` | Azure host or regional egress IP issuing the token request; note that later external replay of the token appears in downstream resource logs, not here. |
| `properties.uniqueTokenIdentifier` | Token identifier (`uti`) that bridges Managed Identity token issuance to `AzureActivity` (`Claims_d.uti`), `MicrosoftGraphActivityLogs` (`SignInActivityId`), and Key Vault `AuditEvent` identity claims where emitted. Note that `StorageBlobLogs` does not contain a `uti` column; correlate Storage data-plane logs on `RequesterObjectId == ServicePrincipalId`, `RequesterAppId`, `CallerIpAddress`, and timestamp windows. |
| `properties.status.errorCode` | Numeric sign-in result (`0` = token issued). |

### What to Investigate

1. Check whether the Managed Identity was recently attached to a VM, Automation Account, or serverless workload via [user-assigned identity assignment](/events/azure-microsoft-managedidentity-userassignedidentities-assign-action/) or paired with [VM Run Command](/events/azure-microsoft-compute-virtualmachines-runcommand-action/) or [VM extension deployment](/events/azure-microsoft-compute-virtualmachines-extensions-write/).
2. Baseline `properties.resourceId` values requested by `properties.servicePrincipalId`; first-time token requests for Azure Key Vault, ARM, Storage (`https://storage.azure.com`), or Microsoft Graph warrant immediate triage.
3. Pivot on `properties.uniqueTokenIdentifier` across `AzureActivity` (`Claims_d.uti`) and `MicrosoftGraphActivityLogs` (`SignInActivityId`), and correlate `properties.servicePrincipalId` against Key Vault [secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/) and `StorageBlobLogs` (`RequesterObjectId`, `RequesterAppId`, `CallerIpAddress`, and timestamp windows) to detect tokens exfiltrated off-host and replayed from non-Azure IP addresses.
4. Review the Managed Identity's Azure RBAC assignments and Entra directory/Graph app roles to verify least privilege.

### Sample Event

**Synthetic scenario.** The sample shows a user-assigned Managed Identity (`uami-occamy-deployer`) successfully acquiring an access token for Azure Key Vault from an Azure compute IP address.

Exact field presence, `resourceId` GUID versus URI formatting, and Diagnostic Settings versus Log Analytics schema serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T18:05:19.4421087Z",
  "resourceId": "/tenants/10000000-0000-4000-8000-000000000001/providers/Microsoft.aadiam",
  "operationName": "Sign-in activity",
  "operationVersion": "1.0",
  "category": "ManagedIdentitySignInLogs",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "resultType": "0",
  "resultSignature": "None",
  "durationMs": 0,
  "callerIpAddress": "198.51.100.88",
  "correlationId": "90000000-0000-4000-8000-000200000031",
  "Level": 4,
  "location": "US",
  "properties": {
    "id": "90000000-0000-4000-8000-000200000032",
    "createdDateTime": "2026-04-15T18:05:19.4421087Z",
    "appId": "40000000-0000-4000-8000-000000000045",
    "servicePrincipalId": "40000000-0000-4000-8000-000000000044",
    "servicePrincipalName": "uami-occamy-deployer",
    "ipAddress": "198.51.100.88",
    "correlationId": "90000000-0000-4000-8000-000200000031",
    "conditionalAccessStatus": "notApplied",
    "resourceDisplayName": "Azure Key Vault",
    "resourceId": "cfa8b339-82a2-471a-a3c9-0fc0be7a4093",
    "tokenIssuerType": "AzureAD",
    "autonomousSystemNumber": 8075,
    "uniqueTokenIdentifier": "siMi004ExampleUtiToken01",
    "status": {
      "errorCode": 0,
      "failureReason": "Other."
    },
    "location": {
      "city": "Des Moines",
      "state": "Iowa",
      "countryOrRegion": "US"
    }
  }
}
```

### Sources

- [Microsoft Entra sign-in logs: Managed identities for Azure resources sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins#managed-identities-for-azure-resources-sign-ins)
- [Azure Monitor Logs table reference: AADManagedIdentitySignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs)
- [MITRE ATT&CK T1552.005](https://attack.mitre.org/techniques/T1552/005/)
- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)
- [MITRE ATT&CK T1078.004](https://attack.mitre.org/techniques/T1078/004/)
