---
title: Microsoft.Storage/storageAccounts/blobServices/containers/delete
description: "Deletes an Azure Blob Storage container through the management plane."
tactics:
  - impact
techniques:
  - T1485
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

Removes the specified blob container and its contents from normal access through the ARM management plane. Container soft-delete, if enabled before deletion, can preserve recovery during its configured retention period. Blob soft-delete alone is not a substitute for container protection; do not label every container deletion permanently unrecoverable.

### Security Context

Malicious deletion can disrupt workloads or destroy data (contextual `T1485`). Approved cleanup uses the same operation. Actual data loss depends on protection settings, immutability policies, retained copies, and recovery outcome.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Storage/storageAccounts/blobServices/containers/delete`. Inspect outcome and final state; request bodies and HTTP details are optional and export-dependent. Data-plane `DeleteContainer` requests use Storage resource logging (`StorageBlobLogs` `StorageDelete` category) instead; this page illustrates the ARM path.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Blob container deletion (`Microsoft.Storage/storageAccounts/blobServices/containers/delete`). |
| `caller` | Principal deleting the container; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the storage account and deleted blob container. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `subscriptionId` | Affected Azure subscription; inspect `tenantId` for Entra tenant context. |
| `correlationId` | Correlates container deletion with preceding blob copies, lock removals, or full storage-account deletion. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Recover the prior container and blob protection settings and inspect any retention, immutability constraints, or preceding [management lock deletions](/events/azure-microsoft-authorization-locks-delete/).
3. Confirm deletion outcome, soft-deleted container state, companion [storage account deletions](/events/azure-microsoft-storage-storageaccounts-delete/), and available independent backups.
4. Check `StorageBlobLogs` for prior [CopyBlob](/events/azure-copyblob/) or read activity and assess dependent workload failures; the container name alone does not establish its contents.

### Sample Event

**Synthetic scenario.** The sample records management-plane deletion of customers. It contains no data inventory, protection configuration, or recovery attempt.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Storage/storageAccounts/blobServices/containers/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001/blobServices/default/containers/customers"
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
    "uti": "ctnrDel222ExampleUti",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100010010",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100010011",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:51:14.4218812Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100110110",
  "operationName": {
    "value": "Microsoft.Storage/storageAccounts/blobServices/containers/delete",
    "localizedValue": "Delete Blob Container"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Storage",
    "localizedValue": "Microsoft.Storage"
  },
  "resourceType": {
    "value": "Microsoft.Storage/storageAccounts/blobServices/containers",
    "localizedValue": "Microsoft.Storage/storageAccounts/blobServices/containers"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001/blobServices/default/containers/customers",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:51:15.0298128Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001/blobServices/default/containers/customers",
    "message": "Microsoft.Storage/storageAccounts/blobServices/containers/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: Blob Containers - Delete](https://learn.microsoft.com/en-us/rest/api/storagerp/blob-containers/delete?view=rest-storagerp-2024-01-01)
- [Azure Storage: Soft delete for containers](https://learn.microsoft.com/en-us/azure/storage/blobs/soft-delete-container-overview)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
