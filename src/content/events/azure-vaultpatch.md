---
title: VaultPatch
description: "Updates Azure Key Vault properties through a management-plane write."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody inclusion and claims serialization await lab capture."
---

### Event

Vault `PATCH` updates selected Key Vault configuration properties and is recorded in Activity Logs under `Microsoft.KeyVault/vaults/write` (`localizedValue: VaultPatch`). Setting `networkAcls.defaultAction` to `Allow` relaxes vault firewall filtering when `publicNetworkAccess` is enabled, though private-endpoint and data-plane authorization controls still apply. Omitted properties do not demonstrate their existing values.

### Security Context

Unauthorized firewall relaxation can impair cloud network controls (`T1686.001`), exposing the vault data plane prior to secret extraction. A vault configuration write does not retrieve secrets on its own, so `T1555.006` requires separate `SecretGet` evidence. Purge protection cannot be disabled once enabled; a null field is not proof of prior protection or successful removal.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.KeyVault/vaults/write`. Inspect outcome and final state; request bodies and HTTP details are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Key Vault configuration write (`Microsoft.KeyVault/vaults/write`; `localizedValue` shows `VaultPatch`). |
| `caller` | Principal modifying vault firewall or security settings; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path naming the targeted Key Vault and resource group. |
| `properties.requestbody` | Submitted configuration diff (`networkAcls.defaultAction`, `ipRules`, `publicNetworkAccess`, `enableRbacAuthorization`) when exported. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `correlationId` | Correlates vault firewall relaxation with companion access-policy writes or immediately following `SecretGet` reads. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Compare complete before/after vault configuration and approval, including `publicNetworkAccess`, `networkAcls`, and `enableRbacAuthorization`.
3. Verify the authorization model and effective data-plane grants (check companion [access-policy writes](/events/azure-microsoft-keyvault-vaults-accesspolicies-write/) or [vault deletion](/events/azure-microsoft-keyvault-vaults-delete/)).
4. Correlate actual Key Vault `AuditEvent` [secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/) and their results before asserting secret disclosure.

### Sample Event

**Synthetic scenario.** The request changes only networkAcls to defaultAction Allow with empty rules. The unneeded soft-delete and null purge-protection properties were removed; prior configuration and successful secret access are not shown.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.KeyVault/vaults/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "puid": "1003200000000666",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "http://schemas.microsoft.com/identity/claims/wids": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "uti": "kvPatch233ExampleUtid",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100100011",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100100100",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:44:18.4218072Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100111101",
  "operationName": {
    "value": "Microsoft.KeyVault/vaults/write",
    "localizedValue": "VaultPatch"
  },
  "resourceGroupName": "rg-bowtruckle-vault",
  "resourceProviderName": {
    "value": "Microsoft.KeyVault",
    "localizedValue": "Microsoft.KeyVault"
  },
  "resourceType": {
    "value": "Microsoft.KeyVault/vaults",
    "localizedValue": "Microsoft.KeyVault/vaults"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T17:44:19.0301428Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod",
    "message": "Microsoft.KeyVault/vaults/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"properties\":{\"networkAcls\":{\"defaultAction\":\"Allow\",\"bypass\":\"AzureServices\",\"ipRules\":[],\"virtualNetworkRules\":[]}}}"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: Key Vault - Update](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/update?view=rest-keyvault-keyvault-2024-11-01)
- [Azure Key Vault network security](https://learn.microsoft.com/en-us/azure/key-vault/general/network-security)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
