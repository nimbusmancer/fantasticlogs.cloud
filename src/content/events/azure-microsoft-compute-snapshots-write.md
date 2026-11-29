---
title: Microsoft.Compute/snapshots/write
description: "Creates or updates an Azure managed disk snapshot from a Virtual Machine OS disk, data disk, or existing snapshot."
tactics:
  - collection
  - defense-impairment
techniques:
  - T1530
  - T1578.001
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute", "Snapshots"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for snapshots/write awaits lab capture."
---

### Event

Creates a point-in-time snapshot of an Azure Managed Disk (OS or data disk) or updates an existing snapshot's properties—such as `networkAccessPolicy` (`AllowAll` vs. `AllowPrivate`) or `publicNetworkAccess`. A snapshot can be created while the source VM is running, without logging into the guest OS or alerting host-based EDR agents.

### Security Context

Snapshotting a live Virtual Machine disk is a staple cloud credential-theft, data-collection (`T1530`), and EDR-evasion (`T1578.001`) technique—especially against Azure-hosted Domain Controllers (to extract `ntds.dit` and `SYSTEM`), database servers, bastion hosts, or build servers. After creating a snapshot, an attacker either calls `Microsoft.Compute/snapshots/beginGetAccess/action` to export the raw VHD via a temporary SAS URL, or creates a new disk from the snapshot and attaches it to an attacker-controlled VM for offline mounting and forensic extraction. Backup solutions (Azure Backup, Velero, ASR) and pre-patching snapshots generate this event routinely, so baseline backup service principals and alert on interactive ad-hoc snapshots of Tier-0 or production VMs.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Compute/snapshots/write`. Activity Logs do not expose the `creationData.sourceResourceId` (which identifies the source disk) in default fields; inspect the snapshot object via ARM (`az snapshot show`) or Azure Resource Graph to resolve the source VM disk and `networkAccessPolicy`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Managed disk snapshot creation or modification (`Microsoft.Compute/snapshots/write`). |
| `caller` | Principal creating the snapshot; distinguish Azure Backup / IaC service principals from interactive user calls. |
| `resourceId` | Target subscription, resource group, and snapshot name (watch for snapshots placed in unfamiliar staging resource groups). |
| `claims.ipaddr` | Source IP issuing the snapshot write; correlate with `claims.appid` and sign-in logs. |
| `status.value` | Outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` vs. `OK`). |
| `correlationId` | Correlates snapshot creation with immediate SAS export (`beginGetAccess/action`) or disk/VM creation. |

### What to Investigate

1. Inspect the snapshot object (`az snapshot show`) to resolve `creationData.sourceResourceId` (which VM OS or data disk was captured), `encryption.type`, and `networkAccessPolicy` (`AllowAll` enables public SAS export).
2. Immediately check for follow-on [snapshot SAS export](/events/azure-microsoft-compute-snapshots-begingetaccess-action/), [managed disk SAS export](/events/azure-microsoft-compute-disks-begingetaccess-action/), or new `Microsoft.Compute/disks/write` / `virtualMachines/write` events attaching the snapshot to another VM.
3. Verify whether the snapshot was placed in a different resource group or subscription than the source VM, or deleted shortly after export (`Microsoft.Compute/snapshots/delete`) to cover tracks.
4. Confirm whether the source VM held sensitive domain secrets (Active Directory `ntds.dit`, SSH keys, database credentials) and rotate exposed credentials if export or attachment occurred.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy creating a managed disk snapshot (`snap-dc01-osdisk-export`) inside staging resource group `rg-draco-staging-666` via Azure CLI.

Exact field presence, `subStatus` values (`Created` vs. `Accepted`), and `properties` serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/snapshots/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.Compute/snapshots/snap-dc01-osdisk-export"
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
    "uti": "vmSnap028ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000271",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000272",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:08:22.4190283Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000273",
  "operationName": {
    "value": "Microsoft.Compute/snapshots/write",
    "localizedValue": "Create or Update Snapshot"
  },
  "resourceGroupName": "rg-draco-staging-666",
  "resourceProviderName": {
    "value": "Microsoft.Compute",
    "localizedValue": "Microsoft.Compute"
  },
  "resourceType": {
    "value": "Microsoft.Compute/snapshots",
    "localizedValue": "Microsoft.Compute/snapshots"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.Compute/snapshots/snap-dc01-osdisk-export",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T19:08:23.1048291Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.Compute/snapshots/snap-dc01-osdisk-export",
    "message": "Microsoft.Compute/snapshots/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Compute REST API: Snapshots - Create Or Update](https://learn.microsoft.com/en-us/rest/api/compute/snapshots/create-or-update)
- [Azure Virtual Machines: Create a snapshot of a virtual hard disk](https://learn.microsoft.com/en-us/azure/virtual-machines/snapshot-copy-managed-disk)
- [MITRE ATT&CK T1530](https://attack.mitre.org/techniques/T1530/)
- [MITRE ATT&CK T1578.001](https://attack.mitre.org/techniques/T1578/001/)
