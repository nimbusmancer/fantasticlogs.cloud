---
title: Microsoft.KeyVault/vaults/secrets/purge
description: "Permanently and irreversibly purges a soft-deleted secret from an Azure Key Vault."
tactics:
  - impact
techniques:
  - T1485
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault", "Ransomware"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Key Vault AuditEvent SecretPurge properties and HTTP 204 status code serialization await lab capture."
---

### Event

Executes a data-plane `DELETE /deletedsecrets/{secret-name}` request (`operationName: SecretPurge`) against a soft-deleted secret in Azure Key Vault. Whereas `SecretDelete` merely moves a secret into a recoverable soft-deleted state for the vault's retention period (7–90 days), `SecretPurge` permanently destroys the secret and all of its versions with zero recovery path. Vaults with **Purge Protection** enabled (`enablePurgeProtection: true`) reject `SecretPurge` (and `KeyPurge` / `CertificatePurge`) until the soft-delete retention period naturally expires.

### Security Context

Following `SecretDelete` with `SecretPurge` is a high-impact irreversible data-destruction action (`T1485`), matching sibling secret-destruction events (`SecretDelete`, AWS `DeleteSecret`, and GCP `DestroySecretVersion`). Destroying database credentials, signing secrets, or service tokens without purge protection causes immediate production outages and permanent secret loss (whereas `KeyPurge` against customer-managed encryption keys also inhibits encrypted backup recovery). Because production vaults should enable Purge Protection and almost never purge live secrets manually, any `SecretPurge` (or `KeyPurge`) call—whether succeeded or `403` blocked by Purge Protection—is an immediate high-severity alert.

### Log Source

Azure Key Vault resource logs (`category: AuditEvent`), with `operationName: SecretPurge` (monitor alongside `KeyPurge` and `CertificatePurge`). Requires Diagnostic Settings configured on the Key Vault; purge operations do not appear in default ARM Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Irreversible data-plane destruction (`SecretPurge`; also monitor `KeyPurge` and `CertificatePurge`). |
| `identity.claim` | Entra UPN (`upn`), `objectidentifier`, and `appid` purging the secret. |
| `callerIpAddress` | Client IP issuing the permanent purge request. |
| `properties.requestUri` | Targets `/deletedsecrets/<secret-name>`, identifying the permanently destroyed secret. |
| `resultType` | Outcome (`Success` / `Failure`) paired with `properties.httpStatusCode` (`204` purged vs. `403` blocked by Purge Protection or RBAC). |
| `correlationId` | Correlates `SecretPurge` directly with immediately preceding `SecretDelete` bursts. |

### What to Investigate

1. Confirm `resultType` and `properties.httpStatusCode` (`204` = permanently gone; `403` = Purge Protection or RBAC blocked the attempt—still investigate the compromised caller!).
2. Check for preceding [SecretDelete](/events/azure-microsoft-keyvault-vaults-secrets-delete/), [SecretGet](/events/azure-microsoft-keyvault-vaults-secrets-read/) (steal-then-destroy extortion!), and companion [Key Vault deletion](/events/azure-microsoft-keyvault-vaults-delete/).
3. Verify whether other destructive actions ran in parallel across the tenant: [Azure Backup deletion](/events/azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete/), [storage account deletion](/events/azure-microsoft-storage-storageaccounts-delete/), or [SQL database deletion](/events/azure-microsoft-sql-servers-databases-delete/).
4. Enable `enablePurgeProtection: true` on all production Key Vaults and remove `purge` permissions from day-to-day admin roles.

### Sample Event

**Synthetic scenario.** Draco permanently purges the soft-deleted secret `bowtruckle-prod-db-password` from `kv-bowtruckle-prod` (`httpStatusCode: 204`) via Azure CLI. Exact `AuditEvent` `properties` fields remain unverified against a live lab capture.

```json
{
  "time": "2026-04-15T19:26:41.8029144Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "SecretPurge",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "NoContent",
  "resultDescription": "",
  "durationMs": "44",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000400000021",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "id": "https://kv-bowtruckle-prod.vault.azure.net/deletedsecrets/bowtruckle-prod-db-password",
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://kv-bowtruckle-prod.vault.azure.net/deletedsecrets/bowtruckle-prod-db-password?api-version=7.4",
    "httpStatusCode": 204
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault REST API: Purge Deleted Secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/purge-deleted-secret/purge-deleted-secret?view=rest-keyvault-secrets-2025-07-01)
- [Azure Key Vault soft-delete and purge protection](https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
