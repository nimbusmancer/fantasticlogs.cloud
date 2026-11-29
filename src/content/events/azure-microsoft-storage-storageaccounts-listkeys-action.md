---
title: Microsoft.Storage/storageAccounts/listKeys/action
description: "Retrieves an Azure Storage account\u2019s shared access keys."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

Lists storage account keys (`key1`, `key2`) that can authorize broad data-plane access through supported Shared Key mechanisms and sign account/service SAS tokens. These are not ARM administration credentials. Usability depends on service-specific Shared Key settings (`allowSharedKeyAccess`), account existence, key rotation, and network controls.

### Security Context

Unauthorized retrieval can expose credentials (`T1552`). It does not prove any blob or other data was accessed. Approved tooling may also retrieve keys. The keys do not bypass storage firewalls, and disabling applicable Shared Key authorization can prevent their use without rotating them.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Storage/storageAccounts/listKeys/action`. Inspect outcome and final state; request bodies and HTTP details are optional and export-dependent, and returned keys are never written to Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Storage shared-key listing (`Microsoft.Storage/storageAccounts/listKeys/action`). |
| `caller` | Principal retrieving the storage account keys; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path naming the targeted storage account and resource group. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`); key values are omitted. |
| `subscriptionId` | Affected Azure subscription; inspect `tenantId` for Entra tenant context. |
| `correlationId` | Correlates `listKeys` with parallel key-regeneration, blob copy, or cross-service key-harvesting bursts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify approved retrieval and effective management-plane authorization.
3. Inspect `allowSharedKeyAccess`, the targeted storage service, network restrictions, and companion [Account SAS generation](/events/azure-microsoft-storage-storageaccounts-listaccountsas-action/) or [key regeneration](/events/azure-microsoft-storage-storageaccounts-regeneratekey-action/) events.
4. Correlate storage resource logs (`StorageBlobLogs`, including [GetBlob](/events/azure-getblob/) and [CopyBlob](/events/azure-copyblob/) with `AuthenticationType == "AccountKey"` or `"SAS"`) and check for [account deletion](/events/azure-microsoft-storage-storageaccounts-delete/); protect returned keys out of notes.

### Sample Event

**Synthetic scenario.** The sample records successful listKeys without secret values or data-plane activity.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Storage/storageAccounts/listKeys/action",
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
    "uti": "saLk224ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100010101",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100010110",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:58:42.4218107Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100111000",
  "operationName": {
    "value": "Microsoft.Storage/storageAccounts/listKeys/action",
    "localizedValue": "List Storage Account Keys"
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
  "submissionTimestamp": "2026-04-15T17:58:43.0182701Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001/listKeys",
    "message": "Microsoft.Storage/storageAccounts/listKeys/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Storage: Manage storage account access keys](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage)
- [Azure Storage: Prevent Shared Key authorization](https://learn.microsoft.com/en-us/azure/storage/common/shared-key-authorization-prevent)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
