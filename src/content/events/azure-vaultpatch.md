---
title: VaultPatch
description: "Records an Azure Key Vault resource-level AuditEvent when vault configuration, access policies, or firewall settings are patched."
tactics:
  - defense-impairment
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
  - T1686.001
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Azure Key Vault logging & Update REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; Key Vault AuditEvent VaultPatch properties nesting awaits lab capture."
---

### Event

`VaultPatch` is the Azure Key Vault Resource Log (`AuditEvent`) record emitted by the Key Vault service whenever a vault's properties are updated via ARM `PATCH`—such as changing `networkAcls.defaultAction` / `ipRules` / `publicNetworkAccess`, modifying vault access policies, or toggling `enableRbacAuthorization`. On the Azure Resource Manager control plane, the same call logs separately under [Microsoft.KeyVault/vaults/write](/events/azure-microsoft-keyvault-vaults-write/). Setting `networkAcls.defaultAction` to `Allow` relaxes vault firewall filtering when `publicNetworkAccess` is enabled, though private-endpoint and data-plane authorization controls still apply.

### Security Context

Unauthorized `VaultPatch` operations can weaken Key Vault network firewall restrictions (`T1686.001`) or grant unauthorized data-plane roles/access policies (`T1098.003`, aligned with ARM sibling [Microsoft.KeyVault/vaults/write](/events/azure-microsoft-keyvault-vaults-write/)) immediately prior to secret extraction. A vault configuration patch does not retrieve secrets on its own, so `T1555.006` requires separate `SecretGet` evidence. Purge protection cannot be disabled once enabled.

### Log Source

Azure Key Vault resource logs (`category: AuditEvent`) with `operationName: VaultPatch`. **Not enabled by default:** requires Diagnostic Settings explicitly configured on each Key Vault targeting Log Analytics (`AzureDiagnostics` or resource-specific `AZKVAuditLogs`), Storage, or Event Hubs. Pair with always-on ARM `AzureActivity` ([Microsoft.KeyVault/vaults/write](/events/azure-microsoft-keyvault-vaults-write/)) for coverage on vaults without Diagnostic Settings.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Key Vault resource-level audit operation (`VaultPatch`; also monitor `VaultPut` and `VaultAccessPolicyChangedEventGridNotification`). |
| `identity.claim` | Entra UPN (`upn`), `objectidentifier`, and `appid` patching the Key Vault. |
| `callerIpAddress` | Client IP issuing the vault configuration update; correlate with Entra sign-ins. |
| `resourceId` | Full ARM resource ID of the targeted Key Vault. |
| `properties.requestUri` | Management URI patched (`https://management.azure.com/.../vaults/<vault>?api-version=...`). |
| `resultType` | Recorded outcome (`Success` vs. `Failure`) paired with `properties.httpStatusCode` (`200`). |
| `correlationId` | Joins the Key Vault `AuditEvent` `VaultPatch` record with the companion ARM `Microsoft.KeyVault/vaults/write` event and follow-on `SecretGet` reads. |

### What to Investigate

1. Confirm `resultType: Success` and compare caller, source IP, and timing with an approved infrastructure change or IaC pipeline.
2. Correlate `correlationId` with the companion ARM [Microsoft.KeyVault/vaults/write](/events/azure-microsoft-keyvault-vaults-write/) record and diff complete before/after vault configuration (`publicNetworkAccess`, `networkAcls`, `enableRbacAuthorization`, and `accessPolicies`).
3. Verify effective data-plane grants and check companion [access-policy writes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/) or [vault deletion](/events/azure-microsoft-keyvault-vaults-delete/).
4. Correlate subsequent Key Vault `AuditEvent` [secret listings](/events/azure-microsoft-keyvault-vaults-secrets-list/) and [secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/) before asserting secret disclosure.

### Sample Event

**Synthetic scenario.** Draco Malfoy patches `kv-bowtruckle-prod` via Azure CLI to relax `networkAcls.defaultAction` to `Allow` (HTTP `200`, `resultType: Success`), emitting a Key Vault `AuditEvent` `VaultPatch` record. Prior vault configuration and subsequent secret access are not shown in this record alone.

Exact field presence, `identity.claim` nesting, and `properties` payload details for `VaultPatch` remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:44:18.4218072Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "VaultPatch",
  "operationVersion": "2024-11-01",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "82",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000100100011",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod?api-version=2024-11-01",
    "httpStatusCode": 200,
    "networkAcls": {
      "defaultAction": "Allow",
      "bypass": "AzureServices"
    }
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault logging (AuditEvent schema)](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [Azure REST API: Key Vault - Update](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/update?view=rest-keyvault-keyvault-2024-11-01)
- [Azure Key Vault network security](https://learn.microsoft.com/en-us/azure/key-vault/general/network-security)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
