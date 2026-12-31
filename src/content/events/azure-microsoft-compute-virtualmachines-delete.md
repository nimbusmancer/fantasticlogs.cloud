---
title: Microsoft.Compute/virtualMachines/delete
description: "Requests deletion of an Azure virtual machine."
tactics:
  - impact
  - defense-impairment
techniques:
  - T1485
  - T1578.003
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log schema docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log asynchronous acceptance/completion progression and claims serialization await lab capture."
---

### Event

Deletes the VM resource asynchronously. Retention or deletion of attached disks and network interfaces depends on their configured `deleteOption` values. `forceDeletion` controls the deletion procedure; it is not a rule that deletes disks in the same resource group. Inspect prior VM configuration and final resource state.

### Security Context

Malicious deletion can destroy data or remove forensic artifacts (`T1485`, `T1578.003`). Approved decommissioning is common. VM deletion does not necessarily delete retained disks, backups, or exported logs, and an HTTP `202` response is not proof that every resource is gone.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Compute/virtualMachines/delete`. Inspect `status`/`subStatus` and related records; an accepted asynchronous request (`202 Accepted`) is not final resource-state evidence. Request and response bodies are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM virtual machine deletion (`Microsoft.Compute/virtualMachines/delete`). |
| `caller` | Principal requesting VM deletion; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the deleted VM and resource group. |
| `httpRequest.uri` | Shows the ARM `DELETE` endpoint and optional `forceDeletion=true` query parameter if supplied (`parse_json(HTTPRequest).uri` in Log Analytics `AzureActivity`). |
| `status.value` | Outcome paired with `subStatus.value` (`Accepted` HTTP 202 vs. final completion). |
| `correlationId` | Correlates asynchronous `Started`, `Accepted`, and completion (`Succeeded`/`Failed`) Activity Log records for this VM deletion request. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved change ticket.
2. Verify decommission approval, check for prior [management lock deletion](/events/azure-microsoft-authorization-locks-delete/), and recover prior disk/NIC `deleteOption` settings.
3. Follow deletion to completion and inventory retained/deleted disks, network resources, backups, and logs (compare with recent [disk SAS exports](/events/azure-microsoft-compute-disks-begingetaccess-action/) or [VM writes](/events/azure-microsoft-compute-virtualmachines-write-customscript/)).
4. Assess workload outage and actual data/evidence loss; do not invent a preceding snapshot or export chain without log evidence.

### Sample Event

**Synthetic scenario.** The sample records an accepted VM deletion request. It does not show disk deleteOption values, completed removal, or prior exfiltration.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/virtualMachines/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001"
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
  "correlationId": "90000000-0000-4000-8000-000010101000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010101001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T22:08:42.7172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010101010",
  "operationName": {
    "value": "Microsoft.Compute/virtualMachines/delete",
    "localizedValue": "Delete Virtual Machine"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Compute",
    "localizedValue": "Microsoft.Compute"
  },
  "resourceType": {
    "value": "Microsoft.Compute/virtualMachines",
    "localizedValue": "Microsoft.Compute/virtualMachines"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001",
  "status": {
    "value": "Accepted",
    "localizedValue": "Accepted"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T22:08:43.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001",
    "message": "Microsoft.Compute/virtualMachines/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010101011",
    "clientIpAddress": "203.0.113.66",
    "method": "DELETE",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001?api-version=2024-03-01"
  },
  "identity": null
}
```

### Sources

- [Azure Virtual Machines: Delete a VM and attached resources](https://learn.microsoft.com/en-us/azure/virtual-machines/delete)
- [Azure REST API: Virtual Machines - Delete](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/delete?view=rest-compute-2026-04-01)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1578.003](https://attack.mitre.org/techniques/T1578/003/)
