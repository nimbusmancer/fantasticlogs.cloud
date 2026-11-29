---
title: Microsoft.KeyVault/vaults/certificates/read
description: "Reads a Key Vault certificate\u2019s public certificate and metadata."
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

The data-plane `CertificateGet` operation returns a public X.509 certificate and metadata, including references (`sid` and `kid`) to its backing secret and key. It does not return the private key. Exporting an eligible certificate’s private key instead requires reading its backing secret (`SecretGet`) and an exportable certificate policy; non-exportable/HSM keys cannot be assumed exportable.

### Security Context

Enumerating or reading Key Vault certificates can provide cloud service discovery (contextual `T1526`) by identifying certificate names, thumbprints, and backing secret IDs prior to attempting private-key extraction. Because public certificate retrieval alone is not credential theft, no `T1555.006` mapping is assigned here; investigate separate `SecretGet` evidence if private-key export is suspected. Certificate inventory and validation routinely generate this event.

### Log Source

Azure Key Vault resource logs, `AuditEvent` category, with `operationName: CertificateGet`. Enable diagnostic collection to Log Analytics (`AzureDiagnostics`) or another destination. The catalog permission-style title is not the data-plane audit operation name. Export wrappers and casing vary; this is not a default ARM Activity Log read record.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName` | Data-plane operation (`CertificateGet` vs. `CertificateList` or backing `SecretGet`). |
| `identity.claim` | Recorded Entra UPN (`upn`), `objectidentifier`, and `appid` reading the certificate. |
| `callerIpAddress` | Client IP issuing the Key Vault HTTPS request. |
| `properties.id` | Target vault URI, certificate name, and version (also check `properties.requestUri` and `properties.clientInfo`). |
| `resultType` | Outcome (`Success` / `Failure`) paired with `properties.httpStatusCode` (`200` vs. `403`). |
| `correlationId` | Correlates `CertificateGet` discovery with immediately following `SecretGet` private-key export attempts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Confirm caller authorization (including any recent [access-policy changes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/)) and the exact certificate name/version and outcome.
3. Review linked key/secret identifiers and exportability without retrieving private material during routine review.
4. Correlate separate [Key Vault secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/) (`SecretGet`) and downstream certificate authentication before asserting private-key theft.

### Sample Event

**Synthetic scenario.** The sample shows successful CertificateGet for an illustrative version. It contains neither a private key nor evidence of backing-secret retrieval.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "time": "2026-04-15T17:48:21.5421047Z",
  "resourceId": "/SUBSCRIPTIONS/20000000-0000-4000-8000-000000000001/RESOURCEGROUPS/RG-BOWTRUCKLE-VAULT/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-BOWTRUCKLE-PROD",
  "operationName": "CertificateGet",
  "operationVersion": "7.4",
  "category": "AuditEvent",
  "resultType": "Success",
  "resultSignature": "OK",
  "resultDescription": "",
  "durationMs": "47",
  "callerIpAddress": "203.0.113.66",
  "correlationId": "90000000-0000-4000-8000-000100000011",
  "identity": {
    "claim": {
      "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
      "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
      "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
      "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation"
    }
  },
  "properties": {
    "id": "https://kv-bowtruckle-prod.vault.azure.net/certificates/bowtruckle-prod-tls-cert/a197a2b2e441539aff6947a64eacf1a6",
    "clientInfo": "python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39) AZURECLI/2.67.0 (DEB)",
    "requestUri": "https://kv-bowtruckle-prod.vault.azure.net/certificates/bowtruckle-prod-tls-cert/a197a2b2e441539aff6947a64eacf1a6?api-version=7.4",
    "httpStatusCode": 200
  },
  "tenantId": "10000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Key Vault REST API: Get Certificate](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/get-certificate/get-certificate?view=rest-keyvault-certificates-2025-07-01)
- [Azure Key Vault: Export certificates](https://learn.microsoft.com/en-us/azure/key-vault/certificates/how-to-export-certificate)
- [Azure Key Vault logging](https://learn.microsoft.com/en-us/azure/key-vault/general/logging)
- [MITRE ATT&CK T1526](https://attack.mitre.org/techniques/T1526/)
