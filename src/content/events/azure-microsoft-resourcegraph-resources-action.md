---
title: Microsoft.ResourceGraph/resources/action
description: "Executes an Azure Resource Graph KQL query to enumerate Azure resources across subscriptions; not emitted to Azure Activity Logs."
tactics:
  - discovery
techniques:
  - T1580
csp: Azure
service: Azure - Resource Graph
tags: ["Azure", "Resource Graph"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Resource Graph & AADNonInteractiveUserSignInLogs table schema docs; MITRE ATT&CK v19.1). Azure Activity Log does not emit read-only Resource Graph queries; sample illustrates compensating Entra ARM sign-in telemetry."
---

### Event

Executes a `POST /providers/Microsoft.ResourceGraph/resources` KQL query against Azure Resource Graph (ARG), returning an indexed inventory of Azure resources (VMs, storage accounts, Key Vaults, SQL servers, network security groups, managed identities, and custom metadata) across every subscription where the caller holds at least `Reader` access. **Not emitted to Azure Activity Logs:** even though ARG queries use HTTP `POST` (`Microsoft.ResourceGraph/resources/action`), Azure Resource Manager treats them as read-only discovery operations and does **not** write `AzureActivity` records for them.

### Security Context

Azure Resource Graph lets an adversary with low-privilege `Reader` access rapidly inventory an entire multi-subscription Azure estate in a single API call (`T1580`), replacing slow per-resource-provider `GET` loops. Post-compromise scripts routinely query ARG to locate Key Vaults, public storage accounts, VMs with privileged Managed Identities, or Automation Accounts. Because ARM does **not** log ARG queries in `AzureActivity`—even with tenant-level Diagnostic Settings enabled—relying on an `AzureActivity` rule matching `Microsoft.ResourceGraph/resources/action` creates a silent detection gap; defenders must hunt via compensating **Entra ID sign-in logs** targeting Azure Resource Manager (`797f4846-ba00-4fd7-ba43-dac1f8f63013`) paired with immediate follow-on resource enumeration or access alerts.

### Log Source

There is **no** `AzureActivity` event for `Microsoft.ResourceGraph/resources/action` (ARM omits read-only discovery operations from both subscription and tenant Activity Logs). Use compensating **Microsoft Entra ID Sign-In Logs** (`SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`) filtered on `ResourceIdentity == "797f4846-ba00-4fd7-ba43-dac1f8f63013"` (*Windows Azure Service Management API* / ARM) from CLI, PowerShell, or custom SDK clients, correlated with downstream resource-level audit logs. **KQL schema note:** across all four Log Analytics sign-in tables, the target API application GUID lives in `ResourceIdentity` (do not filter on `ResourceId`, which does not exist in `AAD*SignInLogs` and holds `/tenants/<tenantId>/providers/Microsoft.aadiam` in `SigninLogs`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `category` | Compensating Entra sign-in stream (`NonInteractiveUserSignInLogs`, `SignInLogs`, or workload sign-in tables; Log Analytics tables are `SigninLogs` [lowercase `i`] and `AAD*SignInLogs`). |
| `properties.resourceId` | Target API resource ID (`ResourceIdentity` in Log Analytics KQL tables) — `797f4846-ba00-4fd7-ba43-dac1f8f63013` identifies Azure Resource Manager token issuance required for Resource Graph queries. |
| `properties.userPrincipalName` | User or workload identity requesting an ARM token (`UserPrincipalName` / `UserId` / `ServicePrincipalId` in Log Analytics). |
| `properties.appId` | Client application (`AppId` in Log Analytics: `04b07795-8ddb-461a-bbee-02f9e1bf7b46` for Azure CLI, `1950a258-227b-4e31-a9cf-717495945fc2` for Azure PowerShell, vs. Portal `c44b4083-3bb0-49c1-b47d-974e53cbdf3c`). |
| `properties.ipAddress` | Client IP requesting the ARM token (`IPAddress` in Log Analytics); alert on unfamiliar ASNs or non-corporate egress IPs. |
| `properties.uniqueTokenIdentifier` | Unique token identifier (`UniqueTokenIdentifier` in Log Analytics) that pivots into subsequent ARM Activity Log mutations (`Claims_d.uti`) performed with the same token. |

### What to Investigate

1. Hunt Entra sign-in logs for unexpected principals acquiring tokens to Azure Resource Manager (`797f4846-ba00-4fd7-ba43-dac1f8f63013`) via Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`), Azure PowerShell (`1950a258-227b-4e31-a9cf-717495945fc2`), or custom Python/Go SDK user-agents from unfamiliar IPs or unmanaged devices.
2. Correlate ARM token issuance with [Microsoft Graph directory reconnaissance](/events/azure-microsoftgraphactivitylogs-directory-recon/), [interactive user sign-ins](/events/azure-entra-signinlogs-interactive/), and [non-interactive user sign-ins](/events/azure-entra-signinlogs-noninteractive/).
3. Pivot forward in time from the ARM sign-in on `properties.uniqueTokenIdentifier` (`claims.uti`) and `caller` to catch targeted post-discovery actions against high-value assets—such as [Key Vault secret listings](/events/azure-microsoft-keyvault-vaults-secrets-list/), [Key Vault secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/), [storage key listings](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), or [VM Run Command](/events/azure-microsoft-compute-virtualmachines-runcommand-action/).
4. Review overly broad `Reader` assignments at the tenant root or top-level Management Groups (which let a single Resource Graph query enumerate every subscription in the organization).

### Sample Event

**Synthetic compensating-telemetry scenario.** Because Azure Activity Log does **not** emit `Microsoft.ResourceGraph/resources/action`, this sample illustrates the compensating Entra ID `NonInteractiveUserSignInLogs` record generated when `draco@fantasticlogs.cloud` acquires an Azure Resource Manager (`797f4846-ba00-4fd7-ba43-dac1f8f63013`) access token from Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`) to run `az graph query` against an external IP address.

Exact field presence and Diagnostic Settings versus Log Analytics schema serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:49:18.3102944Z",
  "resourceId": "/tenants/10000000-0000-4000-8000-000000000001/providers/Microsoft.aadiam",
  "operationName": "Sign-in activity",
  "operationVersion": "1.0",
  "category": "NonInteractiveUserSignInLogs",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "resultType": "0",
  "resultSignature": "None",
  "durationMs": 0,
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000200000121",
  "Level": 4,
  "location": "US",
  "properties": {
    "id": "90000000-0000-4000-8000-000200000122",
    "createdDateTime": "2026-04-15T17:49:18.3102944Z",
    "userDisplayName": "Draco Malfoy",
    "userPrincipalName": "draco@fantasticlogs.cloud",
    "userId": "30000000-0000-4000-8000-001010011010",
    "appId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "appDisplayName": "Microsoft Azure CLI",
    "ipAddress": "203.0.113.66",
    "clientAppUsed": "Mobile Apps and Desktop clients",
    "userAgent": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "correlationId": "90000000-0000-4000-8000-000200000121",
    "conditionalAccessStatus": "success",
    "isInteractive": false,
    "resourceDisplayName": "Windows Azure Service Management API",
    "resourceId": "797f4846-ba00-4fd7-ba43-dac1f8f63013",
    "authenticationRequirement": "singleFactorAuthentication",
    "incomingTokenType": "refreshToken",
    "tokenIssuerType": "AzureAD",
    "autonomousSystemNumber": 64512,
    "sessionId": "90000000-0000-4000-8000-000200000003",
    "uniqueTokenIdentifier": "argQry013ExampleUtid01",
    "status": {
      "errorCode": 0,
      "failureReason": "Other."
    },
    "deviceDetail": {
      "deviceId": "",
      "displayName": "",
      "operatingSystem": "Linux",
      "browser": "Python",
      "isCompliant": false,
      "isManaged": false
    },
    "location": {
      "city": "Ashburn",
      "state": "Virginia",
      "countryOrRegion": "US"
    }
  }
}
```

### Sources

- [Azure Resource Graph overview](https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview)
- [Azure Resource Graph REST API: Resources](https://learn.microsoft.com/en-us/rest/api/azureresourcegraph/resourcegraph/resources/resources)
- [Microsoft Entra sign-in logs overview](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins)
- [MITRE ATT&CK T1580](https://attack.mitre.org/techniques/T1580/)
