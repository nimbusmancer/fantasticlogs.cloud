---
title: Storage Analytics Logging Disabled (SetBlobServiceProperties)
description: "Disables legacy Azure Storage Analytics logging categories via SetBlobServiceProperties."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Storage Analytics logging & StorageBlobLogs docs; MITRE ATT&CK v19.1). Synthetic StorageBlobLogs SetBlobServiceProperties sample; Microsoft.Storage/storageAccounts/stopLogging/action is not a verified ARM operation."
---

### Event

The legacy catalog slug `Microsoft.Storage/storageAccounts/stopLogging/action` is not a real Azure Resource Manager operation in Microsoft’s operation catalog. Legacy Storage Analytics logging is modified on the **data plane** per storage service via **`SetBlobServiceProperties`** (`PUT https://{account}.blob.core.windows.net/?restype=service&comp=properties` with XML `<Logging><Read>false</Read>...</Logging>`), as well as sibling operations `SetQueueServiceProperties` and `SetTableServiceProperties` (Azure Files does not support classic Storage Analytics logging—`SetFileServiceProperties` has no `<Logging>` element). Modern Azure Monitor storage logging across Blob, Queue, Table, and File services is controlled separately via Azure Monitor diagnostic settings (`Microsoft.Insights/diagnosticSettings/write` or `/delete`, including on `.../fileServices/default`).

### Security Context

Unauthorized disabling of active storage logging can impair cloud visibility (`T1685.002`) prior to data collection or destruction. Because `SetBlobServiceProperties` is also used to modify CORS, soft-delete, versioning, and static website properties — and `StorageBlobLogs` does not record the XML request body — inspect the live Blob service properties to confirm whether logging flags were turned off. Disabling legacy Storage Analytics does not delete historical logs or disable separate Azure Monitor diagnostic settings.

### Log Source

Azure Storage resource logs, `StorageBlobLogs` (`Category: StorageWrite`, `OperationName: SetBlobServiceProperties`), **only when opt-in Azure Monitor diagnostic settings** (`StorageWrite`) are configured on `.../blobServices/default` (and equivalently `StorageQueueLogs` or `StorageTableLogs` for Queue/Table classic Storage Analytics property edits; Azure Files does not support classic Storage Analytics logging and is monitored via Azure Monitor diagnostic settings on `.../fileServices/default`). Do **not** build an `AzureActivity` detection for the nonexistent `stopLogging/action` string; to monitor disabling of modern Azure Monitor storage logging, hunt [Microsoft.Insights/diagnosticSettings/delete](/events/azure-microsoft-insights-diagnosticsettings-delete/) and [diagnosticSettings/write](/events/azure-microsoft-insights-diagnosticsettings-write/) in `AzureActivity`. Note that `RequesterUpn` and `RequesterObjectId` are populated only for Microsoft Entra `OAuth` authentication and remain empty for `AccountKey` or `SAS` calls.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `OperationName` | Data-plane Blob service configuration call (`SetBlobServiceProperties` in `StorageBlobLogs`; also watch Queue/Table equivalents). |
| `AccountName` | Targeted Azure Storage account whose Blob service properties were modified. |
| `AuthenticationType` | Authentication mode (`OAuth`, `AccountKey`, `SAS`); `RequesterUpn` and `RequesterObjectId` are populated only for `OAuth` and are empty for `AccountKey` or `SAS`. |
| `CallerIpAddress` | Client IP and ephemeral source port submitting the `PUT ...?restype=service&comp=properties` request. |
| `Uri`, `OperationVersion` | Confirms `restype=service&comp=properties` endpoint and `x-ms-version` header (Blob data-plane APIs do not pass `api-version` as a query parameter; the XML body is not logged). |
| `StatusCode` | HTTP result (`202` Accepted for `SetBlobServiceProperties`). |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target account, and timing with an approved workflow.
2. Query current Blob service properties (`GetBlobServiceProperties`) to determine whether legacy Storage Analytics `Read`/`Write`/`Delete` logging, soft-delete, or versioning settings were weakened.
3. Inspect Azure Monitor [diagnostic settings](/events/azure-microsoft-insights-diagnosticsettings-delete/) on `.../blobServices/default` and verify whether modern `StorageRead`/`StorageWrite`/`StorageDelete` routes remain active.
4. Correlate immediately following [CopyBlob](/events/azure-copyblob/), [storage key listings](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), or [container/account deletions](/events/azure-microsoft-storage-storageaccounts-blobservices-containers-delete/).

### Sample Event

**Synthetic scenario.** Because `Microsoft.Storage/storageAccounts/stopLogging/action` is not a native ARM Activity Log operation, this sample illustrates the genuine `StorageBlobLogs` (`StorageWrite`) diagnostic event emitted when a principal invokes `SetBlobServiceProperties` on `flcoccamy001`. The XML request body disabling legacy Storage Analytics categories is not logged by `StorageBlobLogs` and must be verified via service properties.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "TimeGenerated": "2026-04-15T18:45:12.4182931Z",
  "AccountName": "flcoccamy001",
  "Category": "StorageWrite",
  "OperationName": "SetBlobServiceProperties",
  "OperationVersion": "2024-08-04",
  "ServiceType": "blob",
  "StatusCode": "202",
  "StatusText": "Success",
  "DurationMs": 36,
  "ServerLatencyMs": 31,
  "RequestBodySize": 312,
  "ResponseBodySize": 0,
  "RequestHeaderSize": 618,
  "ResponseHeaderSize": 294,
  "TlsVersion": "TLS 1.3",
  "AuthenticationType": "OAuth",
  "RequesterObjectId": "30000000-0000-4000-8000-001010011010",
  "RequesterUpn": "draco@fantasticlogs.cloud",
  "RequesterTenantId": "10000000-0000-4000-8000-000000000001",
  "RequesterAppId": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
  "CallerIpAddress": "203.0.113.66:51842",
  "UserAgentHeader": "azsdk-python-storage-blob/12.24.0 Python/3.12.7 (Linux-6.8.0-1015-azure-x86_64-with-glibc2.39)",
  "ClientRequestId": "90000000-0000-4000-8000-000100011010",
  "Uri": "https://flcoccamy001.blob.core.windows.net/?restype=service&comp=properties",
  "OperationCount": 0,
  "_ResourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001/blobServices/default",
  "TenantId": "70000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure RBAC resource provider operations: Microsoft.Storage](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/storage)
- [Azure Storage REST API: Set Blob Service Properties](https://learn.microsoft.com/en-us/rest/api/storageservices/set-blob-service-properties)
- [Azure Storage Analytics logging (classic)](https://learn.microsoft.com/en-us/azure/storage/common/storage-analytics-logging)
- [Azure Monitor Logs table reference: StorageBlobLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
