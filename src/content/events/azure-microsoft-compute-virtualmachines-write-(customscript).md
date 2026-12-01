---
title: Microsoft.Compute/virtualMachines/write
description: "Creates or updates an Azure virtual machine resource."
tactics:
  - defense-impairment
  - impact
techniques:
  - T1578.002
  - T1496.001
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody inclusion and claims serialization await lab capture."
---

### Event

`Microsoft.Compute/virtualMachines/write` is the generic ARM virtual machine create/update operation (`subStatus: Created` for new instances or `OK` for updates). VM extensions such as Custom Script are separate child resources (`Microsoft.Compute/virtualMachines/extensions/write`), even when an ARM deployment provisions them alongside a VM. A `virtualMachines/write` event alone does not establish a Custom Script Extension or guest script execution.

### Security Context

Unauthorized VM creation can spin up rogue compute instances outside standard monitoring or security baselines (`T1578.002`, cross-cloud parity with AWS `RunInstances` and GCP `compute.instances.insert`), attach a privileged Managed Identity, or deploy high-cost GPU/CPU instances for cryptojacking (`T1496.001`) and jump-box infrastructure. Approved infrastructure provisioning routinely emits this event; inspect deployment templates and companion extension writes before attributing script execution or persistence.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Compute/virtualMachines/write`. Inspect `status`/`subStatus` and related records; asynchronous acceptance is not final resource-state evidence. Request bodies are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM virtual machine create/update (`Microsoft.Compute/virtualMachines/write`). |
| `caller` | Principal creating or updating the VM; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the created or modified VM and resource group. |
| `status.value` | Outcome paired with `subStatus.value` (`Created` HTTP 201 for new VMs vs. `OK` for updates). |
| `httpRequest.clientIpAddress` | Client IP issuing the ARM `PUT` request. |
| `correlationId` | Correlates VM creation with companion extension writes, identity attachments, and NIC/NSG writes. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved deployment pipeline or ticket.
2. Recover the actual deployment and previous/new VM configuration (VM size/GPU SKU, `osProfile.customData`, attached Managed Identities, and public IP/NSG) to distinguish creation from an update.
3. Correlate separate [extension writes](/events/azure-microsoft-compute-virtualmachines-extensions-write/), [Run Command](/events/azure-microsoft-compute-virtualmachines-runcommand-action/), [SSH key writes](/events/azure-microsoft-compute-sshpublickeys-write/), or [VM deletion](/events/azure-microsoft-compute-virtualmachines-delete/) records.
4. Check provisioning outcome and guest evidence before attributing script execution or persistent access.

### Sample Event

**Synthetic scenario.** The sample records a VM creation (`subStatus: Created`) without an inline request body; neither VM extension installation (`virtualMachines/extensions/write`) nor guest command execution is shown in this Activity Log record.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/virtualMachines/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-draco-666"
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
  "correlationId": "90000000-0000-4000-8000-000010110100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010110101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T22:34:08.5172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010110110",
  "operationName": {
    "value": "Microsoft.Compute/virtualMachines/write",
    "localizedValue": "Create or Update Virtual Machine"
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
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-draco-666",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T22:34:09.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-draco-666",
    "message": "Microsoft.Compute/virtualMachines/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010110111",
    "clientIpAddress": "203.0.113.66",
    "method": "PUT",
    "url": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-draco-666?api-version=2024-03-01"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: Virtual Machines - Create Or Update](https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/create-or-update?view=rest-compute-2026-04-01)
- [Azure Virtual Machines: Custom Script Extension for Linux](https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-linux)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1578.002](https://attack.mitre.org/techniques/T1578/002/)
- [MITRE ATT&CK T1496.001](https://attack.mitre.org/techniques/T1496/001/)
