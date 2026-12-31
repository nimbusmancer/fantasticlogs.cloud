---
title: Key Vault KeyDecrypt
description: "Uses an Azure Key Vault cryptographic key to decrypt ciphertext or unwrap a Data Encryption Key (DEK) over the Key Vault data plane."
tactics:
  - collection
techniques:
  - T1530
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault", "Encryption"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Azure Key Vault logging & Decrypt REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; Key Vault AuditEvent KeyDecrypt and KeyUnwrap properties serialization await lab capture."
---

### Event

Executes a data-plane cryptographic decryption (`operationName: KeyDecrypt`) or key-unwrapping (`KeyUnwrap`, REST endpoint `/unwrapkey`) request against a Customer-Managed Key (CMK) stored inside Azure Key Vault. Unlike `KeyGet` (which returns only public key material and metadata), `KeyDecrypt` and `KeyUnwrap` perform actual server-side decryption of sensitive application ciphertext, encrypted database keys, or Azure Disk Encryption / Storage CMK wrappers without ever exporting the private key material.

### Security Context

Abusing `KeyDecrypt` or `KeyUnwrap` enables unauthorized decryption of CMK-protected cloud datasets and storage/disk encryption keys (`T1530`)—Azure's counterpart to AWS `kms:Decrypt` for customer-managed data encryption (unlike AWS Secrets Manager, reading Key Vault secrets invokes `SecretGet` rather than `KeyDecrypt`). Attackers who harvest encrypted backups, encrypted blob payloads, or application ciphertext—or who grant themselves `Key Vault Crypto User` permissions—must invoke Key Vault's data plane to unwrap or decrypt them. High-volume applications using envelope encryption emit `KeyUnwrap` / `KeyDecrypt` legitimately from workload Managed Identities, so focus detections on interactive user UPNs (`upn`), Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`), external `callerIpAddress` values, or first-time principals calling `KeyDecrypt`.

### Log Source

Azure Key Vault resource logs (`category: AuditEvent`), with `operationName: KeyDecrypt` (also monitor `KeyUnwrap`, `KeySign`, and `KeyRelease` for Managed HSM / Confidential Computing). Requires Diagnostic Settings enabled on the Key Vault targeting Log Analytics (`AzureDiagnostics` or resource-specific `AZKVAuditLogs`), Storage, or Event Hubs; data-plane crypto operations are never logged in default ARM Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Data-plane cryptographic decryption (`KeyDecrypt`; monitor companion `KeyUnwrap` and `KeySign`). |
| `identity.claim` | Entra UPN (`upn`), `objectidentifier`, and `appid` requesting decryption; alert on unexpected interactive users or CLI apps. |
| `callerIpAddress` | Client IP issuing the decryption request; verify against workload VNet/service egress IPs. |
| `properties.id` | Full Key Vault URI naming the exact cryptographic key and key version used. |
| `properties.clientInfo` | Client user-agent distinguishing SDK workloads from `AZURECLI` or ad-hoc Python scripts. |
| `resultType` | Recorded outcome (`Success` vs. `Failure`) paired with `properties.httpStatusCode` (`200` vs. `403`). |

### What to Investigate

1. Identify which storage accounts, SQL TDE databases, managed disks, or application pipelines rely on the CMK named in `properties.id`.
2. Check whether the caller recently acquired vault permissions via [Key Vault access-policy writes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/), [Key Vault RBAC/settings writes](/events/azure-microsoft-keyvault-vaults-write/), or [Azure RBAC role assignments](/events/azure-microsoft-authorization-roleassignments-write/).
3. Correlate with preceding [KeyGet](/events/azure-microsoft-keyvault-vaults-keys-read/), [SecretGet](/events/azure-microsoft-keyvault-vaults-secrets-read/), [Key Vault network patches](/events/azure-vaultpatch/), or bulk [GetBlob](/events/azure-getblob/) downloads.
4. Rotate compromised CMKs where feasible and enforce Private Endpoints + strict Azure RBAC least privilege (`Key Vault Crypto User` restricted strictly to workload Managed Identities).

### Sample Event

**Synthetic scenario.** Draco invokes `KeyDecrypt` against CMK `cmk-prod-customer-data` inside `kv-bowtruckle-prod` from an external IP using Azure CLI. Exact `AuditEvent` serialization remains unverified against a live lab capture.

```json
{
  "time": "2026-04-15T19:22:14.4192831Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "KeyDecrypt",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "31",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000400000001",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "id": "https://kv-bowtruckle-prod.vault.azure.net/keys/cmk-prod-customer-data/8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e",
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://kv-bowtruckle-prod.vault.azure.net/keys/cmk-prod-customer-data/8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e/decrypt?api-version=7.4",
    "httpStatusCode": 200
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault REST API: Decrypt](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/decrypt/decrypt?view=rest-keyvault-keys-2025-07-01)
- [Azure Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
