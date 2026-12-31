---
title: Microsoft.Compute/virtualMachines/runCommand/action
description: "Requests script execution through Azure VM Action Run Command."
tactics:
  - execution
techniques:
  - T1651
csp: Azure
service: Azure - Compute
tags: ["Azure", "Compute"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; ARM Activity Log omits POST runCommand/action request bodies."
---

### Event

Action Run Command invokes a script through the Azure VM agent (`Microsoft.Compute/virtualMachines/runCommand/action`). Linux scripts run as `root`; Windows scripts run as `SYSTEM`. Direct inbound SSH/RDP is unnecessary, but a functioning agent, required outbound connectivity, and management-plane authorization are still needed. Managed Run Command uses a separate ARM resource workflow (`Microsoft.Compute/virtualMachines/runCommands/write`) that supports concurrent scripts and output redirection to Storage.

### Security Context

Unauthorized commands enable cloud administration command execution (`T1651`) directly inside guest VMs without SSH/RDP or inbound firewall exposure. Legitimate troubleshooting uses the same facility. Because Azure Activity Logs do **not** record the submitted `commandId` or script text, control-plane logs alone establish only *who* invoked Run Command on *which VM* and *when*—not what ran inside the guest OS.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Compute/virtualMachines/runCommand/action` (also monitor Managed Run Command `Microsoft.Compute/virtualMachines/runCommands/write`). **Critical blind spot:** real `AzureActivity` **omits `properties.requestbody` for `POST .../runCommand/action`**, so detections attempting to match PowerShell/Bash keywords directly in `AzureActivity` will miss real executions. Recover the actual executed script and output from guest VM agent logs/downloads (`C:\WindowsAzure\Logs\Plugins\Microsoft.CPlat.Core.RunCommandWindows\` and `C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\...\Downloads\` on Windows; `/var/log/azure/run-command/` and `/var/lib/waagent/run-command/download/` on Linux) and EDR/process telemetry.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM VM Action Run Command invocation (`Microsoft.Compute/virtualMachines/runCommand/action`). |
| `caller` | Principal invoking guest-level command execution; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path identifying the targeted VM and resource group. |
| `claims.ipaddr` | Client source IP submitting the Run Command request; correlate with Entra sign-ins. |
| `status.value` | Outcome paired with `subStatus.value` (`OK` or `Accepted`); check guest exit code and agent logs separately. |
| `correlationId` | Correlates `Started`/`Succeeded` lifecycle records with companion extensions or Serial Console sessions. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target VM, source IP, and timing with an approved change or troubleshooting ticket.
2. Because ARM Activity Logs omit the `runCommand/action` request body, pivot immediately onto the target VM's guest agent directories (`C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\` / `C:\WindowsAzure\Logs\Plugins\` on Windows; `/var/lib/waagent/run-command/` / `/var/log/azure/run-command/` on Linux) and EDR/PowerShell/auditd logs to recover the exact script executed.
3. Correlate companion [Managed Run Command writes](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/run-command-managed) (`Microsoft.Compute/virtualMachines/runCommands/write`), [VM extension writes](/events/azure-microsoft-compute-virtualmachines-extensions-write/), and [Serial Console connections](/events/azure-microsoft-serialconsole-serialports-connect-action/).
4. Check for post-execution persistence or credential theft on the guest (modified `authorized_keys`, new local admins, [SSH public key writes](/events/azure-microsoft-compute-sshpublickeys-write/), or anomalous [Managed Identity sign-ins](/events/azure-entra-signinlogs-managedidentity/)).

### Sample Event

**Synthetic scenario.** `draco@fantasticlogs.cloud` invokes Action Run Command (`POST .../runCommand`) against `vm-occamy-ingest-001` via Azure CLI. Consistent with real ARM Activity Log behavior, the HTTP request body (`commandId` and `script`) is omitted—guest agent logs or EDR telemetry are required to inspect what executed.

Exact field presence, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/virtualMachines/runCommand/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001"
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
  "correlationId": "90000000-0000-4000-8000-000010110000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010110001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T22:24:18.5172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010110010",
  "operationName": {
    "value": "Microsoft.Compute/virtualMachines/runCommand/action",
    "localizedValue": "Run Command on Virtual Machine"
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
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T22:24:19.0148229Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001",
    "message": "Microsoft.Compute/virtualMachines/runCommand/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010110011",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-occamy-ingest-001/runCommand?api-version=2024-03-01"
  },
  "identity": null
}
```

### Sources

- [Azure Virtual Machines: Run scripts in a Linux VM using Action Run Commands](https://learn.microsoft.com/en-us/azure/virtual-machines/linux/run-command)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
