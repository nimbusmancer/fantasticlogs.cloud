---
title: Microsoft.KeyVault/vaults/secrets/delete
description: "Deletes a named Key Vault secret and all its versions."
tactics:
  - impact
techniques:
  - T1485
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Key Vault AuditEvent identity.claim and properties serialization await lab capture."
---

### Event

`SecretDelete` acts on the named secret, including all versions, rather than selecting a single version. With soft-delete enabled, recovery remains possible during retention; purge (`SecretPurge`) is a separate operation. Deleting a stored password does not itself rotate or invalidate that password in the downstream service.

### Security Context

Malicious deletion can disrupt dependent workloads (contextual `T1485`). Approved retirement also uses it. Cached values and redundancy affect impact, and deletion is not proof of immediate application failure or irreversible loss.

### Log Source

Azure Key Vault resource logs, `AuditEvent` category, with `operationName: SecretDelete`. Enable diagnostic collection to Log Analytics (`AzureDiagnostics`) or another destination. The catalog permission-style title is not the data-plane audit operation name. Export wrappers and casing vary; this is not a default ARM Activity Log record.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Data-plane deletion (`SecretDelete` vs. irreversible `SecretPurge`). |
| `identity.claim` | Recorded Entra UPN (`upn`), `objectidentifier`, and `appid` deleting the secret. |
| `callerIpAddress` | Client IP issuing the Key Vault `DELETE` request. |
| `properties.id` | Vault URI and named secret being deleted (all versions affected; no secret value logged). |
| `resultType` | Outcome (`Success` / `Failure`) paired with `properties.httpStatusCode` (`200`). |
| `correlationId` | Correlates secret deletion with preceding `SecretGet` reads, `SecretPurge`, or vault deletion. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Confirm the secret name, outcome, retention, purge protection, and any recovery, [SecretPurge](/events/azure-microsoft-keyvault-vaults-secrets-purge/), or [vault deletion](/events/azure-microsoft-keyvault-vaults-delete/) records.
3. Review dependent applications and observed retrieval failures, including caches and alternative credentials.
4. Coordinate recovery or downstream credential rotation according to the actual incident; check separately for prior [secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/) rather than inferring exfiltration.

### Sample Event

**Synthetic scenario.** The sample deletes bowtruckle-prod-db-password without a version suffix. It does not show purge, downstream password invalidation, or application impact.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T18:13:42.6029771Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "SecretDelete",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "33",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000100001000",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "id": "https://kv-bowtruckle-prod.vault.azure.net/secrets/bowtruckle-prod-db-password",
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://kv-bowtruckle-prod.vault.azure.net/secrets/bowtruckle-prod-db-password?api-version=7.4",
    "httpStatusCode": 200
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault REST API: Delete Secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/delete-secret/delete-secret?view=rest-keyvault-secrets-2025-07-01)
- [Azure Key Vault soft-delete overview](https://learn.microsoft.com/en-us/azure/key-vault/general/soft-delete-overview)
- [Azure Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
