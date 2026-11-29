---
title: Microsoft.KeyVault/vaults/keys/read
description: "Reads a Key Vault key\u2019s public material and metadata."
tactics:
  - discovery
techniques:
  - T1526
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Key Vault AuditEvent identity.claim and properties serialization await lab capture."
---

### Event

`KeyGet` returns the public portion and metadata of a stored key. It does not return private key material; symmetric key material is not returned either. Decrypt, sign, unwrap, and secure key-release workflows are distinct operations with their own permissions and controls.

### Security Context

Enumerating or inspecting Key Vault keys can support cloud service discovery (contextual `T1526`), identifying key identifiers, algorithms, and permitted operations prior to cryptographic misuse or destructive actions. Public-key lookup is normal cryptographic application behavior and does not by itself demonstrate credential theft, private-key export, or decryption, so no credential-access technique is assigned here.

### Log Source

Azure Key Vault resource logs, `AuditEvent` category, with `operationName: KeyGet`. Enable diagnostic collection to Log Analytics (`AzureDiagnostics`) or another destination. The catalog permission-style title is not the data-plane audit operation name. Export wrappers and casing vary; this is not a default ARM Activity Log read record.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Data-plane operation (`KeyGet` vs. `KeyList`, `KeyDecrypt`, `KeySign`, or `KeyRelease`). |
| `identity.claim` | Recorded Entra UPN (`upn`), `objectidentifier`, and `appid` reading the key metadata. |
| `callerIpAddress` | Client IP issuing the Key Vault HTTPS request. |
| `properties.id` | Target vault URI, key name, and version (also check `properties.requestUri` and `properties.clientInfo`). |
| `resultType` | Outcome (`Success` / `Failure`) paired with `properties.httpStatusCode` (`200` vs. `403`). |
| `correlationId` | Correlates `KeyGet` discovery with subsequent cryptographic operations or secret reads. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Confirm caller, exact key/version, result, and approved application purpose (check recent [access-policy changes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/)).
3. Review key type, permitted operations, and effective data-plane authorization.
4. Correlate separate cryptographic-operation (`KeyDecrypt`, `KeySign`, `KeyUnwrap`), key-release, or [secret read](/events/azure-microsoft-keyvault-vaults-secrets-read/) records before asserting decryption, signing, or credential disclosure.

### Sample Event

**Synthetic scenario.** The sample records successful KeyGet. It contains no key response, private material, or cryptographic-operation evidence.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:50:33.2148201Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "KeyGet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "32",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000100000111",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "id": "https://kv-bowtruckle-prod.vault.azure.net/keys/bowtruckle-data-encryption-key/d00df1366a6c3ebde0c4e97370076507",
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://kv-bowtruckle-prod.vault.azure.net/keys/bowtruckle-data-encryption-key/d00df1366a6c3ebde0c4e97370076507?api-version=7.4",
    "httpStatusCode": 200
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault REST API: Get Key](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/get-key/get-key?view=rest-keyvault-keys-2025-07-01)
- [Azure Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [MITRE ATT&CK T1526](https://attack.mitre.org/techniques/T1526/)
