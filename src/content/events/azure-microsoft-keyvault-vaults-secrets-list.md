---
title: Key Vault SecretList
description: "Enumerates the names, identifiers, and metadata of secrets stored in an Azure Key Vault without returning secret values."
tactics:
  - discovery
techniques:
  - T1526
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; Key Vault AuditEvent SecretList properties serialization awaits lab capture."
---

### Event

Executes a data-plane `GET /secrets` request against an Azure Key Vault (`operationName: SecretList`), returning the list of secret names, versionless identifiers, content types, tags, and enabled/expiration attributes. `SecretList` does **not** return plaintext secret values; callers must issue subsequent `SecretGet` calls to retrieve individual values.

### Security Context

`SecretList` (alongside `KeyList` and `CertificateList`) is the classic cloud secret-store discovery precursor (`T1526`) immediately preceding automated Key Vault credential dumping (`SecretGet`). In healthy production workloads, applications typically know the exact secret name they need and call `SecretGet` directly—meaning `SecretList` calls from service principals, Managed Identities, or interactive CLI/Python clients across multiple vaults are high-signal indicators of post-compromise enumeration. Opening the Secrets blade in the Azure Portal or running secret-sync controllers (such as External Secrets Operator / CSI Driver with broad list queries) can also emit `SecretList`.

### Log Source

Azure Key Vault resource logs (`category: AuditEvent`), with `operationName: SecretList`. Requires Diagnostic Settings enabled on each Key Vault targeting Log Analytics (`AzureDiagnostics`), Storage, or Event Hubs; data-plane Key Vault listings are never recorded in default ARM Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Data-plane secret enumeration (`SecretList`; also watch `KeyList`, `CertificateList`, and `SecretListVersions`). |
| `identity.claim` | Entra UPN (`upn`), `objectidentifier`, and `appid` enumerating the vault's secrets. |
| `callerIpAddress` | Client IP issuing the listing call; alert on external or non-application IPs. |
| `properties.requestUri` | Vault endpoint queried (`https://<vault>.vault.azure.net/secrets?api-version=...`). |
| `properties.clientInfo` | Client user-agent distinguishing Azure Portal browsing from `AZURECLI`, PowerShell, or custom SDK scripts. |
| `resultType` | Outcome (`Success` vs. `Failure`) paired with `properties.httpStatusCode` (`200` vs. `403`—repeated `403` sweeps also signal recon). |

### What to Investigate

1. Check whether `SecretList` was immediately followed by a rapid burst of [SecretGet](/events/azure-microsoft-keyvault-vaults-secrets-read/), [KeyGet](/events/azure-microsoft-keyvault-vaults-keys-read/), or [CertificateGet](/events/azure-microsoft-keyvault-vaults-certificates-read/) requests by the same `objectidentifier` or `callerIpAddress`.
2. Pivot across **all** Key Vaults in the tenant for the same caller to detect multi-vault discovery sweeps (especially pairs of `403` failures and `200` successes).
3. Inspect preceding management-plane changes on the vault, including [Key Vault access-policy writes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/), [Key Vault network/firewall patches](/events/azure-vaultpatch/), or new RBAC `Key Vault Secrets User` role assignments.
4. Distinguish legitimate Azure Portal administration (`clientInfo` / Portal `appid`) from unexpected CLI or workload Managed Identity sweeps.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy enumerating all secrets inside `kv-bowtruckle-prod` via Azure CLI (`SecretList`, HTTP `200`) seconds before retrieving individual secret values.

Exact field presence, `identity.claim` nesting, and `properties.id` behavior on `SecretList` remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:50:42.1928411Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "SecretList",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "34",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000200000261",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "id": "https://kv-bowtruckle-prod.vault.azure.net/secrets",
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://kv-bowtruckle-prod.vault.azure.net/secrets?api-version=7.4",
    "httpStatusCode": 200
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault REST API: Get Secrets (SecretList)](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secrets/get-secrets?view=rest-keyvault-secrets-2025-07-01)
- [Azure Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [MITRE ATT&CK T1526](https://attack.mitre.org/techniques/T1526/)
