---
title: Microsoft.KeyVault/vaults/secrets/read
description: "Reads the value of an Azure Key Vault secret."
tactics:
  - credential-access
techniques:
  - T1555.006
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Key Vault AuditEvent identity.claim and properties serialization await lab capture."
---

### Event

`SecretGet` returns the secret value to an authorized client over HTTPS. Listing secrets (`SecretList`) returns metadata, not their values. A versioned request selects that version; omitting the version requests the latest. Audit records describe access but never contain the returned secret value.

### Security Context

Unauthorized access can expose credentials from a cloud secret store (`T1555.006`). Normal application retrieval is frequent. A suggestive secret name does not prove its contents, compromised caller intent, or use against a database.

### Log Source

Azure Key Vault resource logs, `AuditEvent` category, with `operationName: SecretGet`. Enable diagnostic collection to Log Analytics (`AzureDiagnostics`) or another destination. The catalog permission-style title is not the data-plane audit operation name. Export wrappers and casing vary; this is not a default ARM Activity Log read record.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Data-plane secret read (`SecretGet` vs. metadata-only `SecretList`). |
| `identity.claim` | Recorded Entra UPN (`upn`), `objectidentifier`, and `appid` retrieving the secret. |
| `callerIpAddress` | Client IP issuing the Key Vault HTTPS `GET` request. |
| `properties.id` | Target vault URI, secret name, and version (also check `properties.requestUri` and `properties.clientInfo`). |
| `resultType` | Outcome (`Success` / `Failure`) paired with `properties.httpStatusCode` (`200` vs. `403`). |
| `correlationId` | Correlates `SecretGet` bursts with prior access-policy edits or certificate discovery. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify the caller, effective vault authorization (check recent [access-policy changes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/) or [Key Vault network patches](/events/azure-vaultpatch/)), secret name/version, and result.
3. Compare retrieval timing and volume with the application’s normal behavior, and check preceding [secret listings](/events/azure-microsoft-keyvault-vaults-secrets-list/) plus companion [certificate reads](/events/azure-microsoft-keyvault-vaults-certificates-read/) or [secret deletions](/events/azure-microsoft-keyvault-vaults-secrets-delete/).
4. Correlate downstream authentication and access evidence securely; avoid placing secret values in incident notes.

### Sample Event

**Synthetic scenario.** The sample records successful retrieval of an illustrative version of bowtruckle-prod-db-password. No returned value, prior policy change, or downstream use is shown.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:51:09.7842155Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "SecretGet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "28",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000100001011",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "id": "https://kv-bowtruckle-prod.vault.azure.net/secrets/bowtruckle-prod-db-password/0a6d57ee888b8ca36d60ab241430d713",
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://kv-bowtruckle-prod.vault.azure.net/secrets/bowtruckle-prod-db-password/0a6d57ee888b8ca36d60ab241430d713?api-version=7.4",
    "httpStatusCode": 200
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault REST API: Get Secret](https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret/get-secret?view=rest-keyvault-secrets-2025-07-01)
- [Azure Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [MITRE ATT&CK T1555.006](https://attack.mitre.org/techniques/T1555/006/)
