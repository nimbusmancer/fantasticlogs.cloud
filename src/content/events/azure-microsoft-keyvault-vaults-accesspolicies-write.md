---
title: Microsoft.KeyVault/vaults/accessPolicies/write
description: "Changes access-policy entries for an Azure Key Vault."
tactics:
  - persistence
  - privilege-escalation
techniques:
  - T1098.003
csp: Azure
service: Azure - Key Vault
tags: ["Azure", "Key Vault"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Key Vault Update Access Policy REST API & Activity Log schema docs; MITRE ATT&CK v19.1). Sample is synthetic; StartRequest vs. EndRequest requestbody inclusion awaits lab capture."
---

### Event

Changes data-plane permissions under the vault access-policy authorization model. In Azure RBAC mode, data access is controlled by role assignments instead. The API selects `add`, `replace`, or `remove` in the URL `operationKind`; a body alone does not identify the mode.

### Security Context

Unauthorized access-policy grants confer additional cloud-role privileges (`T1098.003`) over vault secrets, keys, and certificates. Secret `get` can disclose a secret value, while key `get` returns public material/metadata rather than private keys. A policy change does not prove subsequent data access and does not override network restrictions.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.KeyVault/vaults/accessPolicies/write`. **Critical detection coverage note:** standard Azure CLI (`az keyvault set-policy`), Azure Portal, and ARM/Terraform vault updates routinely modify `properties.accessPolicies[]` via [`Microsoft.KeyVault/vaults/write`](/events/azure-microsoft-keyvault-vaults-write/) rather than `Microsoft.KeyVault/vaults/accessPolicies/write` (which is emitted when calling the `PUT .../vaults/{vaultName}/accessPolicies/{operationKind}` subresource endpoint directly)—monitor both operations in `AzureActivity` alongside opt-in Key Vault `AuditEvent` logs (`VaultPatch`/`VaultPut`). In addition, `AzureActivity` typically populates `properties.requestbody` on `Started` (`StartRequest`) lifecycle records and omits or empties it on `Succeeded` (`EndRequest`) records; join `Started` and `Succeeded` records by `correlationId` rather than assuming `requestbody` is present on `Succeeded` rows.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Key Vault access-policy write (`Microsoft.KeyVault/vaults/accessPolicies/write`; also monitor companion `Microsoft.KeyVault/vaults/write`). |
| `caller` | Principal modifying vault data-plane permissions; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path naming the targeted Key Vault access-policy subresource (`.../vaults/<name>/accessPolicies/<operationKind>`). |
| `properties.requestbody` | Submitted `accessPolicies[]` array containing recipient `objectId`, `tenantId`, and `permissions` (`keys`, `secrets`, `certificates`); query on the `Started` (`StartRequest`) record and join by `correlationId` to `Succeeded`/`Failed` completion records. |
| `status.value` | Lifecycle outcome (`Started` on `StartRequest` vs. `Succeeded` / `Failed` on `EndRequest`) paired with `subStatus.value`. |
| `correlationId` | Joins the `Started` (`requestbody`) and `Succeeded`/`Failed` (`EndRequest`) Activity Log records of this operation. |

### What to Investigate

1. Confirm the final `Succeeded`/`Failed` `EndRequest` outcome sharing the same `correlationId` and compare actor, target, and timing with an approved workflow.
2. Verify the vault authorization model, request URL `operationKind`, previous/new policy entries, and companion [`Microsoft.KeyVault/vaults/write`](/events/azure-microsoft-keyvault-vaults-write/) or [Key Vault network/configuration patches](/events/azure-vaultpatch/) (since `az keyvault set-policy` and Portal updates commonly log under `vaults/write`).
3. Review the principal IDs and individual key, secret, and certificate permissions; key `get`/`list` does not grant `decrypt`.
4. Correlate Key Vault `AuditEvent` logs including [secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/), [certificate reads](/events/azure-microsoft-keyvault-vaults-certificates-read/), and [key reads](/events/azure-microsoft-keyvault-vaults-keys-read/), alongside vault network restrictions.

### Sample Event

**Synthetic scenario.** This sample models the `Started` (`StartRequest`) Activity Log record (where `AzureActivity` exposes `properties.requestbody`) for an `add` subresource call granting keys `get`/`list` and secrets `get`/`list` with an empty certificates permission list. Pair by `correlationId` with the companion `EndRequest` (`Succeeded` / `Failed`) record to confirm final outcome; subsequent data-plane access is absent.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.KeyVault/vaults/accessPolicies/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod/accessPolicies/add"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "aud": "https://management.core.windows.net/",
    "iss": "https://sts.windows.net/10000000-0000-4000-8000-000000000001/",
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "puid": "1003200000000666",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "http://schemas.microsoft.com/identity/claims/wids": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "uti": "kvAccPol202ExampleUti",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100000000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100000001",
  "eventName": {
    "value": "StartRequest",
    "localizedValue": "Start request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:46:55.8174302Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100000010",
  "operationName": {
    "value": "Microsoft.KeyVault/vaults/accessPolicies/write",
    "localizedValue": "Update Access Policy"
  },
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000100000099",
    "clientIpAddress": "203.0.113.66",
    "method": "PUT",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod/accessPolicies/add?api-version=2023-07-01"
  },
  "resourceGroupName": "rg-bowtruckle-vault",
  "resourceProviderName": {
    "value": "Microsoft.KeyVault",
    "localizedValue": "Microsoft.KeyVault"
  },
  "resourceType": {
    "value": "Microsoft.KeyVault/vaults/accessPolicies",
    "localizedValue": "Microsoft.KeyVault/vaults/accessPolicies"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod/accessPolicies/add",
  "status": {
    "value": "Started",
    "localizedValue": "Started"
  },
  "subStatus": {
    "value": "",
    "localizedValue": ""
  },
  "submissionTimestamp": "2026-04-15T17:46:56.4023881Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod/accessPolicies/add",
    "message": "Microsoft.KeyVault/vaults/accessPolicies/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"properties\":{\"accessPolicies\":[{\"tenantId\":\"10000000-0000-4000-8000-000000000001\",\"objectId\":\"30000000-0000-4000-8000-001010011010\",\"permissions\":{\"keys\":[\"get\",\"list\"],\"secrets\":[\"get\",\"list\"],\"certificates\":[]}}]}}"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Key Vault: Assign a Key Vault access policy vs. Azure RBAC](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-access-policy)
- [Azure REST API: Vaults - Update Access Policy](https://learn.microsoft.com/en-us/rest/api/keyvault/keyvault/vaults/update-access-policy?view=rest-keyvault-keyvault-2024-11-01)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
