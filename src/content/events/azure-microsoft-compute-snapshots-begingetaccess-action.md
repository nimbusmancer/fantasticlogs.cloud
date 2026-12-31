---
title: Microsoft.Compute/snapshots/beginGetAccess/action
description: "Requests temporary access to an Azure managed-disk snapshot."
tactics:
  - collection
techniques:
  - T1530
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log schema docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody inclusion and asynchronous status progression await lab capture."
---

### Event

Requests time-limited SAS access to a managed-disk snapshot. Inspect access mode and duration; the illustrative request asks for `Read`. A `202` response represents asynchronous acceptance and must be followed to final status. Availability and use depend on resource state and configured export/network controls.

### Security Context

Unauthorized snapshot export access can prepare cloud-data collection (contextual `T1530`) without detaching or interrupting the source VM. Backup and migration are common. Issuing a SAS does not prove bytes were downloaded or transferred to a different cloud account, so `T1537` is not assigned to this event alone.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Compute/snapshots/beginGetAccess/action`. Inspect `status`/`subStatus` and related records; an accepted asynchronous request (`202 Accepted`) is not final resource-state evidence. Request and response bodies are optional and export-dependent, and the generated SAS URI is not logged.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM snapshot SAS export request (`Microsoft.Compute/snapshots/beginGetAccess/action`). |
| `caller` | Principal requesting snapshot export access; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the targeted snapshot and resource group. |
| `properties.requestbody` | Captures `access` mode (`Read`) and `durationInSeconds` when included in the Activity Log export. |
| `status.value` | Request outcome paired with `subStatus.value` (`Accepted` HTTP 202 vs. final completion); no live SAS belongs in notes. |
| `correlationId` | Correlates asynchronous `Started`, `Accepted`, and completion (`Succeeded`/`Failed`) Activity Log records for this `beginGetAccess/action` request. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify export approval, resource ownership, [snapshot creation](/events/azure-microsoft-compute-snapshots-write/) provenance, and applicable network/Private Link export restrictions (`networkAccessPolicy`).
3. Confirm final access-grant outcome, expiration or `endGetAccess` revocation, and check for companion [managed disk SAS exports](/events/azure-microsoft-compute-disks-begingetaccess-action/).
4. Identify actual destination and bytes accessed before claiming exfiltration. An unrelated [CopyBlob](/events/azure-copyblob/) example is not corroborating evidence.

### Sample Event

**Synthetic scenario.** The sample requests one hour of read access. It does not show a returned SAS, completed VHD download, or a linked copy operation.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/snapshots/beginGetAccess/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/snapshots/snap-occamy-data-666"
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
  "correlationId": "90000000-0000-4000-8000-000010100000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010100001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:32:08.5172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010100010",
  "operationName": {
    "value": "Microsoft.Compute/snapshots/beginGetAccess/action",
    "localizedValue": "Get Snapshot SAS URI"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Compute",
    "localizedValue": "Microsoft.Compute"
  },
  "resourceType": {
    "value": "Microsoft.Compute/snapshots",
    "localizedValue": "Microsoft.Compute/snapshots"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/snapshots/snap-occamy-data-666",
  "status": {
    "value": "Accepted",
    "localizedValue": "Accepted"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T19:32:09.0218739Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "requestbody": "{\"access\":\"Read\",\"durationInSeconds\":3600}",
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/snapshots/snap-occamy-data-666",
    "message": "Microsoft.Compute/snapshots/beginGetAccess/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010100011",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/snapshots/snap-occamy-data-666/beginGetAccess?api-version=2023-10-02"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: Snapshots - Grant Access](https://learn.microsoft.com/en-us/rest/api/compute/snapshots/grant-access?view=rest-compute-2026-04-01)
- [Azure Virtual Machines: Restrict disk import/export with private links](https://learn.microsoft.com/en-us/azure/virtual-machines/disks-enable-private-links-for-import-export-portal)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
