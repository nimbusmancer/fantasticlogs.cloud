---
title: CopyBlob
description: "Requests a server-side copy of an Azure blob."
tactics:
  - collection
  - exfiltration
techniques:
  - T1530
  - T1537
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage", "Blob Storage"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; StorageBlobLogs SourceUri/DestinationUri population on cross-account CopyBlob awaits lab capture."
---

### Event

Copies from a source URI to the destination addressed by the request. Source and destination authorization are separate; `x-ms-copy-source` identifies the source. Copy Blob can complete asynchronously, so HTTP `202` does not prove the copy finished. Inspect the copy status and resulting destination object.

### Security Context

Unauthorized copies may collect cloud data (`T1530`) or transfer it to another cloud account (`T1537`). Migration and backup are common. Account names and object paths do not establish external ownership, sensitive contents, or completed exfiltration.

### Log Source

Azure Storage resource logs, `StorageBlobLogs` when routed in resource-specific mode to Log Analytics (note: `OperationCount` is **0-indexed** — `0` for the primary `CopyBlob` call — so use row `count()` rather than summing `OperationCount`). Collect relevant Blob service diagnostic categories, including `StorageWrite` for this destination copy request. Resource logs require diagnostic configuration; the source account alone may not expose a destination-account event.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `AccountName` | Destination Azure Storage account receiving the `CopyBlob` request. |
| `SourceUri` | Source blob URI being copied (`DestinationUri` and `Uri` identify the target path); verify ownership of both accounts. |
| `AuthenticationType` | Destination authentication mechanism (`OAuth`, `AccountKey`, `SAS`); separate from source authorization. |
| `RequesterUpn` | Entra identity initiating the destination request (paired with `RequesterObjectId` and `RequesterTenantId`). |
| `CallerIpAddress` | Client IP and ephemeral source port making the copy call. |
| `StatusCode` | HTTP outcome (`202` indicates asynchronous acceptance, not completed transfer; `ResponseBodySize` of `0` is expected). |
| `TenantId` | Log Analytics workspace ID (not the Entra tenant ID); `_ResourceId` identifies the logged storage account. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Resolve source/destination ownership, authorizations (including any prior [storage account key listing](/events/azure-microsoft-storage-storageaccounts-listkeys-action/) or [storage account network/access writes](/events/azure-microsoft-storage-storageaccounts-write/)), and diagnostic coverage for both accounts (check for [logging impairment](/events/azure-microsoft-storage-storageaccounts-stoplogging-action/)).
3. Confirm copy ID/status and destination contents using approved evidence; a zero-byte response is not the amount copied.
4. Correlate source `StorageRead` events (such as [GetBlob](/events/azure-getblob/)) and downstream access. Do not link an unrelated blob path to a managed-disk SAS event.

### Sample Event

**Synthetic scenario.** The destination logs an accepted copy request for a Parquet blob. This is not the disk/snapshot export described elsewhere. The source query is omitted to avoid illustrating a usable SAS; source authorization and copy completion are not shown.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "TimeGenerated": "2026-04-15T19:38:42.5172983Z",
  "AccountName": "flcdracoexfil666",
  "Category": "StorageWrite",
  "OperationName": "CopyBlob",
  "OperationVersion": "2024-08-04",
  "ServiceType": "blob",
  "StatusCode": "202",
  "StatusText": "Success",
  "DurationMs": 84,
  "ServerLatencyMs": 78,
  "RequestBodySize": 0,
  "ResponseBodySize": 0,
  "RequestHeaderSize": 1248,
  "ResponseHeaderSize": 412,
  "TlsVersion": "TLS 1.3",
  "AuthenticationType": "OAuth",
  "RequesterObjectId": "30000000-0000-4000-8000-001010011010",
  "RequesterUpn": "draco@fantasticlogs.cloud",
  "RequesterTenantId": "10000000-0000-4000-8000-000000000001",
  "RequesterAppId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
  "CallerIpAddress": "203.0.113.66:54321",
  "UserAgentHeader": "azsdk-python-storage-blob/12.24.0 Python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39)",
  "ClientRequestId": "90000000-0000-4000-8000-000001110000",
  "Uri": "https://flcdracoexfil666.blob.core.windows.net/loot/customers/2026-q2/luna_lovegood.parquet",
  "OperationCount": 0,
  "SourceUri": "https://flcoccamy001.blob.core.windows.net/customers/2026-q2/luna_lovegood.parquet",
  "DestinationUri": "https://flcdracoexfil666.blob.core.windows.net/loot/customers/2026-q2/luna_lovegood.parquet",
  "_ResourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.Storage/storageAccounts/flcdracoexfil666/blobServices/default",
  "TenantId": "70000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Storage REST API: Copy Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/copy-blob)
- [Azure Monitor Logs table reference: StorageBlobLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
