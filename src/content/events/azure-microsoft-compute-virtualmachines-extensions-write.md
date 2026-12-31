---
title: Microsoft.Compute/virtualMachines/extensions/write
description: "Creates or updates an extension on an Azure virtual machine."
tactics:
  - execution
techniques:
  - T1651
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log schema & Custom Script Extension docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody omission on EndRequest/Succeeded records awaits lab capture."
---

### Event

Installs or configures a VM extension. Behavior depends on its publisher, type, settings, and guest-agent state. Custom Script can download files and execute a supplied command or script; `fileUris` alone does not establish which command ran. It normally runs once for a configuration, not automatically on every boot.

### Security Context

Unauthorized script-capable extension use can support cloud administration command execution (`T1651`). Routine agent deployment uses the same operation. An extension write does not by itself establish a reverse shell, persistence, or successful guest execution.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Compute/virtualMachines/extensions/write`. Inspect `status`/`subStatus` and related records; asynchronous acceptance is not final resource-state evidence. **Important logging caveat:** `AzureActivity` does not reliably populate `properties.requestbody` on `EndRequest` (`Succeeded`) records—when ARM logs a request body at all, it appears on the `Started` (`StartRequest`) record (join via `correlationId`), and for VM extensions ARM commonly omits extension settings payloads altogether (`protectedSettings` are always encrypted and omitted). Do not gate CustomScript detections on `ActivityStatusValue == "Succeeded"` combined with `requestbody`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM VM extension write (`Microsoft.Compute/virtualMachines/extensions/write`). |
| `caller` | Principal installing or updating the extension; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path identifying the target VM and extension resource name. |
| `properties.requestbody` | Optional and typically absent on `EndRequest` (`Succeeded`) records; check companion `Started` (`StartRequest`) records by `correlationId` when exported, and verify actual `publisher`, `type`, and `settings` via ARM extension state (`az vm extension list` / instance view) and guest agent logs (`C:\WindowsAzure\Logs\Plugins\` or `/var/log/azure/`). `protectedSettings` are omitted. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` vs. `OK`). |
| `correlationId` | Correlates `Started`, `Accepted`, and completion (`Succeeded`/`Failed`) lifecycle records for this extension write request. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Recover the publisher, handler type/version, and complete settings through authorized evidence collection; protect sensitive settings.
3. Compare guest-agent and extension instance-view results with guest process, file, and network telemetry, and check companion [Run Command](/events/azure-microsoft-compute-virtualmachines-runcommand-action/) or [VM write](/events/azure-microsoft-compute-virtualmachines-write-customscript/) logs.
4. Inspect actual script content without executing it, and verify any persistent changes separately.

### Sample Event

**Synthetic scenario.** The sample shows a `Succeeded` `EndRequest` Activity Log record for installing an extension named `installerCustomScript`. Consistent with real ARM `EndRequest` behavior, `properties.requestbody` is omitted—check any companion `Started` (`StartRequest`) record by `correlationId`, ARM extension state (`az vm extension list` / instance view), and guest agent logs (`C:\WindowsAzure\Logs\Plugins\` or `/var/log/azure/`) to recover the handler type and executed script.

Exact field presence, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/virtualMachines/extensions/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001/extensions/installerCustomScript"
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
  "correlationId": "90000000-0000-4000-8000-000010101100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010101101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T22:18:08.4172395Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010101110",
  "operationName": {
    "value": "Microsoft.Compute/virtualMachines/extensions/write",
    "localizedValue": "Create or update virtual machine extension"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Compute",
    "localizedValue": "Microsoft.Compute"
  },
  "resourceType": {
    "value": "Microsoft.Compute/virtualMachines/extensions",
    "localizedValue": "Microsoft.Compute/virtualMachines/extensions"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001/extensions/installerCustomScript",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T22:18:09.0184277Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001/extensions/installerCustomScript",
    "message": "Microsoft.Compute/virtualMachines/extensions/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010101111",
    "clientIpAddress": "203.0.113.66",
    "method": "PUT",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001/extensions/installerCustomScript?api-version=2024-03-01"
  },
  "identity": null
}
```

### Sources

- [Azure Virtual Machines: Custom Script Extension for Linux](https://learn.microsoft.com/en-us/azure/virtual-machines/extensions/custom-script-linux)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
