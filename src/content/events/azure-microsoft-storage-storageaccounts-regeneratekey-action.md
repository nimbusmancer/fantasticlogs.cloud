---
title: Microsoft.Storage/storageAccounts/regenerateKey/action
description: "Regenerates a selected Azure Storage account access key."
tactics:
  - credential-access
  - impact
techniques:
  - T1552
  - T1531
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody inclusion and claims serialization await lab capture."
---

### Event

Replaces the selected storage account key (`key1` or `key2`) and returns updated key information to the authorized caller. Requests signed using the old key, including associated account/service SAS tokens, can lose access. The other account key and Entra-based authorization are separate; impact depends on what clients actually use.

### Security Context

Unauthorized rotation can expose newly generated credentials (`T1552`) or disrupt legitimate workload access (`T1531`). Planned rotation is normal. This is not application-token theft, and one rotation does not prove all applications failed or the new key was used.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Storage/storageAccounts/regenerateKey/action`. Inspect outcome and final state; request bodies and HTTP details are optional and export-dependent, and rotated key secrets are never written into Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Storage key regeneration (`Microsoft.Storage/storageAccounts/regenerateKey/action`). |
| `caller` | Principal regenerating the key; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the targeted storage account and resource group. |
| `properties.requestbody` | Identifies which key (`keyName`: `key1` vs. `key2`) was regenerated when exported; key material is omitted. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `correlationId` | Correlates key regeneration with prior `listKeys` calls or immediate `StorageBlobLogs` access spikes. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved key-rotation workflow.
2. Verify `keyName`, approved rotation, companion [listKeys calls](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), and the returned operation outcome without recording live key values.
3. Inventory clients and SAS tokens tied to that key, fallback to the other key, and non-key Entra RBAC authentication.
4. Correlate observed authentication failures and subsequent `StorageBlobLogs` activity (including [CopyBlob](/events/azure-copyblob/)) before claiming outage or credential abuse.

### Sample Event

**Synthetic scenario.** The sample regenerates key1, with no returned key, client inventory, or authentication results shown.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Storage/storageAccounts/regenerateKey/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001"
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
    "uti": "saRk225ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100010111",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100011000",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:59:18.5028207Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100111001",
  "operationName": {
    "value": "Microsoft.Storage/storageAccounts/regenerateKey/action",
    "localizedValue": "Regenerate Storage Account Keys"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Storage",
    "localizedValue": "Microsoft.Storage"
  },
  "resourceType": {
    "value": "Microsoft.Storage/storageAccounts",
    "localizedValue": "Microsoft.Storage/storageAccounts"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T17:59:19.0421112Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001/regenerateKey",
    "message": "Microsoft.Storage/storageAccounts/regenerateKey/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"keyName\":\"key1\"}"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: Storage Accounts - Regenerate Key](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/regenerate-key?view=rest-storagerp-2024-01-01)
- [Azure Storage: Manage storage account access keys](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
