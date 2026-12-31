---
title: Microsoft.Compute/disks/beginGetAccess/action
description: "Requests temporary access to an Azure managed disk."
tactics:
  - collection
techniques:
  - T1530
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log schema & download-vhd docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody inclusion and asynchronous status progression await lab capture."
---

### Event

Requests time-limited SAS access to a managed disk. Inspect access mode and duration; the illustrative request asks for `Read`. A `202` response represents asynchronous acceptance and must be followed to final status. Availability and use depend on resource state and configured export/network controls.

### Security Context

Unauthorized export access can prepare cloud-data collection (contextual `T1530`), enabling offline extraction of VHD files (and credential stores such as SAM/NTDS/SSH keys inside them). Backup and migration are common. Issuing a SAS does not prove bytes were downloaded or transferred to a different cloud account, so `T1537` is not assigned to this event alone.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Compute/disks/beginGetAccess/action`. Inspect `status`/`subStatus` and related records; an accepted asynchronous request (`202 Accepted`) is not final resource-state evidence. Request and response bodies are optional and export-dependent, and the generated SAS token is not logged.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM managed-disk SAS export request (`Microsoft.Compute/disks/beginGetAccess/action`). |
| `caller` | Principal requesting disk export access; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the targeted managed disk and resource group. |
| `properties.requestbody` | Captures `access` mode (`Read` vs. `Write`), `durationInSeconds`, and optional `getSecureVMGuestStateSAS` flag when included. |
| `status.value` | Request outcome paired with `subStatus.value` (`Accepted` HTTP 202 vs. final completion); no live SAS is logged. |
| `correlationId` | Correlates asynchronous `Started`, `Accepted`, and completion (`Succeeded`/`Failed`) Activity Log records for this `beginGetAccess/action` request. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify export approval, resource ownership, disk state (unattached vs. attached to a deallocated VM, since Azure blocks direct disk SAS export while a VM is running—check for a preceding `Microsoft.Compute/virtualMachines/deallocate/action` or disk detachment), and applicable network/Private Link export restrictions (`networkAccessPolicy`).
3. Confirm final access-grant outcome, expiration or `endGetAccess` revocation, and check for parallel [snapshot SAS export requests](/events/azure-microsoft-compute-snapshots-begingetaccess-action/).
4. Identify actual destination and bytes accessed before claiming exfiltration. An unrelated [CopyBlob](/events/azure-copyblob/) example is not corroborating evidence.

### Sample Event

**Synthetic scenario.** The sample requests one hour of read access. It does not show a returned SAS, completed VHD download, or a linked copy operation.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/disks/beginGetAccess/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/disks/vm-demiguise-infer-001-osdisk"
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
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud"
  },
  "correlationId": "90000000-0000-4000-8000-000010011100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010011101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T21:42:18.7382194Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010011110",
  "operationName": {
    "value": "Microsoft.Compute/disks/beginGetAccess/action",
    "localizedValue": "Get Disk SAS URI"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Compute",
    "localizedValue": "Microsoft.Compute"
  },
  "resourceType": {
    "value": "Microsoft.Compute/disks",
    "localizedValue": "Microsoft.Compute/disks"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/disks/vm-demiguise-infer-001-osdisk",
  "status": {
    "value": "Accepted",
    "localizedValue": "Accepted"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T21:42:19.0184217Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "requestbody": "{\"access\":\"Read\",\"durationInSeconds\":3600,\"getSecureVMGuestStateSAS\":false}",
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/disks/vm-demiguise-infer-001-osdisk",
    "message": "Microsoft.Compute/disks/beginGetAccess/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010011111",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/disks/vm-demiguise-infer-001-osdisk/beginGetAccess?api-version=2023-10-02"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: Disks - Grant Access](https://learn.microsoft.com/en-us/rest/api/compute/disks/grant-access?tabs=HTTP&view=rest-compute-2024-03-01)
- [Azure Virtual Machines: Restrict disk import/export with private links](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-private-links-for-import-export-portal)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
