---
title: Microsoft.Storage/storageAccounts/write
description: "Creates or updates an Azure Storage account, including public network access, firewall rules, anonymous blob access, and Shared Key authentication settings."
tactics:
  - defense-impairment
  - collection
techniques:
  - T1686.001
  - T1530
csp: Azure
service: Azure - Azure Storage
tags: ["Azure", "Azure Storage", "Firewall"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log request-body omission and ARM Change Analysis diffing for storageAccounts/write await lab capture."
---

### Event

Creates a new Azure Storage account or modifies security, network, and access properties on an existing storage account (`Microsoft.Storage/storageAccounts/write`). Key security controls altered by this operation include `publicNetworkAccess` (`Enabled` vs. `Disabled`), `networkAcls.defaultAction` (`Allow` vs. `Deny`), firewall IP allowlists (`networkAcls.ipRules`), `allowBlobPublicAccess` (anonymous public read), `allowSharedKeyAccess` (key/SAS auth), `allowCrossTenantReplication`, and `supportsHttpsTrafficOnly`.

### Security Context

Relaxing a storage account's firewall or re-enabling `allowSharedKeyAccess` or `allowBlobPublicAccess` is a high-frequency cloud defense-impairment (`T1686.001`) and cloud-storage collection staging (`T1530`) step—analogous to AWS `PutBucketPublicAccessBlock` / `PutAccountPublicAccessBlock`. Even when an attacker already holds storage keys or Entra Storage Blob Data Reader permissions, private-endpoint-only storage accounts block external downloads until the attacker flips `publicNetworkAccess: Enabled`, adds their IP to `networkAcls.ipRules`, or opens `defaultAction: Allow`. Routine storage provisioning and IaC updates also emit `storageAccounts/write`, so correlate with Azure Resource Graph / Change Analysis diffs to catch security regressions specifically.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Storage/storageAccounts/write`. Because `AzureActivity` typically omits the exact JSON body of modified properties, combine this event with **Azure Resource Graph Change Analysis (`ResourceChanges`)** or `az storage account show` to verify which security property actually changed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Storage account creation or security/network update (`Microsoft.Storage/storageAccounts/write`). |
| `caller` | Principal modifying the storage account; distinguish Terraform/Bicep pipelines from interactive users. |
| `resourceId` | Full ARM path naming the targeted storage account and resource group. |
| `claims.ipaddr` | Source IP issuing the change; check whether this same IP was added to `networkAcls.ipRules`. |
| `status.value` | Recorded outcome (`Succeeded` vs. `Failed`) paired with `subStatus.value` (`OK` for update vs. `Created` for new account). |
| `correlationId` | Correlates firewall/access relaxation with preceding policy deletions or immediate `GetBlob`/`CopyBlob` downloads. |

### What to Investigate

1. Query Azure Resource Graph `ResourceChanges` (or inspect `az storage account show`) for regressions in `publicNetworkAccess`, `networkAcls.defaultAction`, `networkAcls.ipRules`, `allowBlobPublicAccess`, `allowSharedKeyAccess`, and `allowCrossTenantReplication`.
2. Check whether the change was preceded by [Azure Policy assignment deletion](/events/azure-microsoft-authorization-policyassignments-delete/) or [policy exemption creation](/events/azure-microsoft-authorization-policyexemptions-write/) designed to bypass public-storage `Deny` policies.
3. Correlate immediately following data-plane activity in `StorageBlobLogs` ([GetBlob](/events/azure-getblob/) and [CopyBlob](/events/azure-copyblob/)) and management-plane [listKeys](/events/azure-microsoft-storage-storageaccounts-listkeys-action/) / [listAccountSas](/events/azure-microsoft-storage-storageaccounts-listaccountsas-action/) calls.
4. Check for companion `Microsoft.Storage/storageAccounts/blobServices/containers/write` setting `publicAccess: Blob` or `Container` (which exposes blobs anonymously once `allowBlobPublicAccess` is enabled).

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy updating `flcoccamy001` via Azure CLI (`subStatus: OK`, indicating an update to an existing storage account).

Exact field presence, `properties` serialization, and ARM Change Analysis correlation fields remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Storage/storageAccounts/write",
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
    "uti": "saWrt026ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000251",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000252",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:59:11.3182940Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000253",
  "operationName": {
    "value": "Microsoft.Storage/storageAccounts/write",
    "localizedValue": "Create or Update Storage Account"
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
  "submissionTimestamp": "2026-04-15T17:59:12.0124819Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Storage/storageAccounts/flcoccamy001",
    "message": "Microsoft.Storage/storageAccounts/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Storage REST API: Storage Accounts - Update](https://learn.microsoft.com/en-us/rest/api/storagerp/storage-accounts/update)
- [Azure Storage: Configure Azure Storage firewalls and virtual networks](https://learn.microsoft.com/en-us/azure/storage/common/storage-network-security)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
