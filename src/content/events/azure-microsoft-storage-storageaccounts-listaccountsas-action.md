---
title: Microsoft.Storage/storageAccounts/listAccountSas/action
description: "Generates a management-plane Account Shared Access Signature (SAS) token granting broad, reusable data-plane access across an Azure Storage account."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage", "SAS"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Storage listAccountSas & shared-key-authorization-prevent docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for listAccountSas/action awaits lab capture."
---

### Event

Invokes the ARM `listAccountSas` action to sign and return an Account Shared Access Signature (SAS) token using the storage account's Shared Key (`key1`/`key2`) without directly calling `listKeys`. An Account SAS can span multiple services (Blob, File, Queue, Table), grant read/write/delete/list permissions across every container, remain valid for months or years, and continue working even if the generating user's Entra account is later disabled—until the backing account key is rotated or `allowSharedKeyAccess` is disabled.

### Security Context

Generating an Account SAS via ARM is a quieter credential-minting path than `listKeys/action` (`T1552`), because security teams frequently alert on `listKeys` while overlooking `listAccountSas/action` and `listServiceSas/action` (actual blob reads occur separately on the data plane). Note that `allowSharedKeyAccess: false` blocks *data-plane usage* of Shared Keys and Account/Service SAS tokens (`403 KeyBasedAuthenticationNotPermitted`), but does **not** block ARM management-plane `listAccountSas/action` or `listKeys/action` calls (which are governed by Azure RBAC—so alert on them even when `allowSharedKeyAccess` is currently `false`, as an attacker may probe accounts or re-enable Shared Key via `storageAccounts/write`). Attackers seeking Entra-backed tokens when Shared Key is disabled instead call `GetUserDelegationKey` on the data plane (`StorageBlobLogs`). Portal SAS generators and legacy data-transfer jobs also call `listAccountSas/action`, so baseline expected principals and investigate unexpected interactive calls.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Storage/storageAccounts/listAccountSas/action`. Monitor companion `Microsoft.Storage/storageAccounts/listServiceSas/action` in `AzureActivity` and data-plane `GetUserDelegationKey` in `StorageBlobLogs`. The generated SAS token string and expiry parameters are **not** recorded in the Activity Log.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Management-plane Account SAS generation (`Microsoft.Storage/storageAccounts/listAccountSas/action`). |
| `caller` | Principal minting the SAS token; verify approved data-engineering or backup workflow. |
| `resourceId` | Targeted Azure Storage account and resource group. |
| `claims.ipaddr` | Source IP generating the SAS; pair with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `correlationId` | Correlates SAS generation with parallel `listKeys`, firewall relaxation, or immediate blob reads. |

### What to Investigate

1. Confirm whether the caller had an approved reason to generate an Account SAS (which bypasses Entra RBAC and cannot be individually revoked without rotating keys).
2. Check for companion [storage key listings](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), `listServiceSas/action`, and [storage account configuration updates](/events/azure-microsoft-storage-storageaccounts-write/) enabling `allowSharedKeyAccess` or relaxing network rules.
3. Pivot immediately into `StorageBlobLogs` (and File/Queue/Table logs) filtering on `AuthenticationType == "SAS"` for [GetBlob](/events/azure-getblob/), `ListBlobs`, and [CopyBlob](/events/azure-copyblob/) requests following the timestamp.
4. To invalidate an unauthorized Account SAS, rotate both storage keys ([regenerateKey](/events/azure-microsoft-storage-storageaccounts-regeneratekey-action/)) or disable `allowSharedKeyAccess` on the storage account.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy invoking `listAccountSas/action` against `flcoccamy001` via Azure CLI.

Exact field presence, `properties` serialization, and request-body omission remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Storage/storageAccounts/listAccountSas/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "uti": "saSas025ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000241",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000242",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:00:08.5129043Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000243",
  "operationName": {
    "value": "Microsoft.Storage/storageAccounts/listAccountSas/action",
    "localizedValue": "List Storage Account SAS"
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
  "submissionTimestamp": "2026-04-15T18:00:09.1048290Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001/listAccountSas",
    "message": "Microsoft.Storage/storageAccounts/listAccountSas/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Storage REST API: Storage Accounts - List Account SAS](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/list-account-sas)
- [Azure Storage: Grant limited access using shared access signatures (SAS)](https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
