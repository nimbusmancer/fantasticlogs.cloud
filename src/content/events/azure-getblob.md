---
title: GetBlob
description: "Downloads the contents of an Azure Blob Storage object over the data plane."
tactics:
  - collection
techniques:
  - T1530
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage", "Blob Storage"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; StorageBlobLogs AccountKey vs. OAuth Requester field population awaits lab capture."
---

### Event

Reads and downloads the contents (or a byte range) of an object stored in Azure Blob Storage via an HTTP `GET` request to the Blob service data plane. Unlike management-plane ARM operations, `GetBlob` logs directly record the downloaded blob path, `ResponseBodySize` in bytes, `CallerIpAddress`, `UserAgentHeader`, and `AuthenticationType` (`OAuth`, `AccountKey`, `SAS`, or `Anonymous`).

### Security Context

`GetBlob` is the primary Azure Storage data-plane event for bulk cloud storage collection and direct exfiltration (`T1530`), analogous to AWS S3 `GetObject` and GCP `storage.objects.get`. High-risk patterns include `GetBlob` bursts using `AuthenticationType == "AccountKey"` or `"SAS"` immediately after key/SAS harvesting (where `RequesterUpn` and `RequesterObjectId` are blank, making `CallerIpAddress` and `UserAgentHeader` essential), `AuthenticationType == "Anonymous"` downloads against unintentionally public containers, or high-volume `AzCopy` / Python SDK downloads from external IPs. Application reads, CDN origins, and ETL pipelines generate huge legitimate `GetBlob` volume, so scope alerting to sensitive storage accounts, anomalous client IPs, `AccountKey`/`SAS`/`Anonymous` authentication, and volume spikes.

### Log Source

Azure Storage resource logs (`StorageBlobLogs` table when routed in resource-specific mode to Log Analytics), under diagnostic category `StorageRead`, with `OperationName: GetBlob`. **Not enabled by default:** `StorageRead` diagnostic settings must be configured explicitly on the Blob service (`/blobServices/default`) of each storage account.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `OperationName` | Data-plane blob read (`GetBlob`; correlate with `ListBlobs` enumeration in the same `StorageRead` stream). |
| `AccountName`, `ObjectKey` | Targeted Azure Storage account and normalized `/<account>/<container>/<blob>` object key (preferred over `Uri` for grouping, since `Uri` can include query parameters). |
| `AuthenticationType`, `AuthenticationHash` | Authorization method (`OAuth`, `AccountKey`, `SAS`, `Anonymous`) and optional hash of the Shared Key or SAS signature for clustering stolen-key/SAS downloads; `AccountKey` and `SAS` omit Entra user attribution (`RequesterUpn`). |
| `CallerIpAddress` | Client IP and source port downloading the blob; critical when authenticating with Shared Key, SAS, or Anonymous access. |
| `ResponseBodySize` | Bytes transferred to the caller; sum across a time window to quantify potential data exfiltration. |
| `UserAgentHeader` | Client tooling signature (for example, `AzCopy`, `azsdk-python-storage-blob`, `StorageExplorer`, or `curl`). |
| `RequesterUpn` | Entra identity when `AuthenticationType == "OAuth"` (blank for `AccountKey`, `SAS`, or `Anonymous`); check `RequesterObjectId` and `RequesterAppId`. |

### What to Investigate

1. Aggregate `ResponseBodySize`, row counts (`count()`), and distinct `ObjectKey` / `Uri` paths per `CallerIpAddress` and `AuthenticationType` to quantify total requests, objects, and bytes downloaded (note: `OperationCount` is a **0-based** per-request sub-operation index — `0` for a single `GetBlob` — not a request counter).
2. When `AuthenticationType` is `AccountKey` or `SAS`, pivot to ARM Activity Logs for preceding [storage key listings](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), [Account SAS generations](/events/azure-microsoft-storage-storageaccounts-listaccountsas-action/), User Delegation SAS (`GetUserDelegationKey`), or [storage account network/access modifications](/events/azure-microsoft-storage-storageaccounts-write/).
3. Check for companion `ListBlobs` discovery bursts, cross-account [CopyBlob](/events/azure-copyblob/) transfers, or destructive [blob container deletions](/events/azure-microsoft-storage-storageaccounts-blobservices-containers-delete/) / [storage logging disablement](/events/azure-microsoft-storage-storageaccounts-stoplogging-action/).
4. If Shared Key or SAS abuse is confirmed, rotate storage keys (`regenerateKey`), disable `allowSharedKeyAccess` where feasible, and enforce Entra OAuth + Private Endpoints / firewall rules.

### Sample Event

**Synthetic scenario.** The sample records a `GetBlob` download (`42,819,584` bytes) of a Parquet customer file from `flcoccamy001` authenticated via `AccountKey` (leaving Entra requester identity fields empty) from an external IP using `AzCopy`.

Exact field presence, `AuthenticationHash` formatting, and empty-string versus `null` requester columns remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "TimeGenerated": "2026-04-15T18:01:22.7190421Z",
  "AccountName": "flcoccamy001",
  "Category": "StorageRead",
  "OperationName": "GetBlob",
  "OperationVersion": "2024-08-04",
  "ServiceType": "blob",
  "StatusCode": "200",
  "StatusText": "Success",
  "DurationMs": 612,
  "ServerLatencyMs": 41,
  "RequestBodySize": 0,
  "ResponseBodySize": 42819584,
  "RequestHeaderSize": 512,
  "ResponseHeaderSize": 648,
  "TlsVersion": "TLS 1.3",
  "AuthenticationType": "AccountKey",
  "RequesterObjectId": "",
  "RequesterUpn": "",
  "RequesterTenantId": "",
  "RequesterAppId": "",
  "CallerIpAddress": "203.0.113.66:51904",
  "UserAgentHeader": "AzCopy/10.27.1 Azure-Storage/0.15 (go1.23.2; linux)",
  "ClientRequestId": "90000000-0000-4000-8000-000200000231",
  "Uri": "https://flcoccamy001.blob.core.windows.net/customers/2026-q2/luna_lovegood.parquet",
  "ObjectKey": "/flcoccamy001/customers/2026-q2/luna_lovegood.parquet",
  "OperationCount": 0,
  "_ResourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001",
  "TenantId": "70000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Storage REST API: Get Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/get-blob)
- [Azure Monitor Logs table reference: StorageBlobLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
