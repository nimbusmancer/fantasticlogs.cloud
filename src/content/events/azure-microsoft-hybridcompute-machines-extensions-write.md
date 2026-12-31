---
title: Microsoft.HybridCompute/machines/extensions/write
description: "Deploys or updates a VM extension (such as CustomScriptExtension or CustomScript) on an Azure Arc-enabled on-premises or multi-cloud server."
tactics:
  - execution
  - lateral-movement
techniques:
  - T1651
  - T1072
csp: Azure
service: Azure - Azure Arc
tags: ["Azure", "Azure Arc", "Hybrid"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Azure Connected Machine agent architecture & HybridCompute docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log request-body serialization for HybridCompute extensions/write awaits lab capture."
---

### Event

Deploys or modifies an Azure Arc machine extension (`Microsoft.HybridCompute/machines/extensions/write`)—such as `CustomScriptExtension` (Windows) or `CustomScript` (Linux)—on an on-premises, AWS, or GCP server enrolled in Azure Arc. The locally running Azure Connected Machine Agent extension manager (`gc_extension_service.exe` / `ExtensionService` on Windows, or `extd.service` / `extd` / `gc_linux_service` on Linux, alongside `himdsd`; `azcmagent` is the CLI management tool) polls Azure over outbound HTTPS and executes the extension payload directly on the hybrid host with `NT AUTHORITY\SYSTEM` (Windows) or `root` (Linux) privileges, requiring zero inbound firewall rules or VPN access into the corporate network. Note that Azure Arc Run Command is a separate resource operation (`Microsoft.HybridCompute/machines/runCommands/write`) rather than a machine extension.

### Security Context

Azure Arc extension deployment is one of the highest-impact **cloud-to-on-premises lateral movement and execution** vectors in modern hybrid enterprises (`T1651`, `T1072`). An adversary who compromises an Azure RBAC `Azure Connected Machine Resource Administrator`, `Contributor`, or `Owner` on the resource group hosting Arc-enrolled on-premises Domain Controllers, SQL servers, or ESXi jump boxes can achieve instant `SYSTEM`/`root` code execution inside the corporate data center straight from the Azure control plane. Also monitor companion `Microsoft.HybridCompute/machines/runCommands/write`. Approved patching, Azure Monitor Agent (`AzureMonitorLinuxAgent`/`AzureMonitorWindowsAgent`), and Defender onboarding legitimately write Arc extensions, so alert aggressively on `CustomScriptExtension`, `CustomScript`, `AdminCenter`, or interactive callers.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.HybridCompute/machines/extensions/write` (also watch `Microsoft.HybridCompute/machines/runCommands/write` and `extensions/delete`). Because `protectedSettings` (such as inline `commandToExecute` secrets) are omitted from Activity Logs, correlate with on-premises EDR / Windows Event `4688` / Sysmon / Linux `auditd` telemetry on the target Arc machine.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Deploys code/agent extension to an Azure Arc hybrid server (`Microsoft.HybridCompute/machines/extensions/write`). |
| `caller` | Principal executing code on the on-premises/multi-cloud host; verify against approved automation pipelines. |
| `resourceId` | Identifies the target Arc-enrolled server (`machines/<hostname>`) and extension name (`extensions/CustomScriptExtension`). |
| `claims.ipaddr` | Source IP issuing the hybrid execution call; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed` / `Accepted`) paired with `subStatus.value`. |
| `correlationId` | Correlates Arc extension deployment with preceding Arc Defender/AMA extension deletions or on-prem host alerts. |

### What to Investigate

1. Inspect the extension `type` (`CustomScriptExtension`, `CustomScript`, `AdminCenter`) and `settings` (`fileUris`, `commandToExecute` if non-protected) via `az connectedmachine extension show`.
2. Check for preceding [Azure Arc extension deletions](/events/azure-microsoft-hybridcomputer-machines-extensions-delete/) (such as removing `MDE.Windows` / `AzureMonitorWindowsAgent` before deploying a custom script) and compare with native Azure [VM extension writes](/events/azure-microsoft-compute-virtualmachines-extensions-write/).
3. Pivot immediately onto the target on-premises server's EDR and host logs to recover the executed payload: on Windows, inspect PowerShell/Security (`4688`/`4104`), `gc_extension_service.exe` (`ExtensionService`) child processes, and `%SystemDrive%\ProgramData\GuestConfig\ext_mgr_logs`; on Linux, inspect `auditd` for `extd` (`extd.service` / `gc_linux_service`) child processes executing under `/var/lib/waagent/` (extension downloads in `/opt/GC_Ext/downloads`) and review `/var/lib/GuestConfig/ext_mgr_logs`.
4. Harden Azure Arc with extension allowlists (`azcmagent config set extensions.allowlist`) or block `CustomScriptExtension` via `extensions.blocklist` and Azure Policy on Tier-0 on-premises servers.

### Sample Event

**Synthetic scenario.** Draco deploys `CustomScriptExtension` onto an Azure Arc-enrolled on-premises server (`DC01-ONPREM`) via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.HybridCompute/machines/extensions/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-arc-onprem-servers/providers/Microsoft.HybridCompute/machines/DC01-ONPREM/extensions/CustomScriptExtension"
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
    "uti": "arcExt010ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000091",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000092",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:45:11.6129043Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000093",
  "operationName": {
    "value": "Microsoft.HybridCompute/machines/extensions/write",
    "localizedValue": "Create or Update Machine Extension"
  },
  "resourceGroupName": "rg-arc-onprem-servers",
  "resourceProviderName": {
    "value": "Microsoft.HybridCompute",
    "localizedValue": "Microsoft.HybridCompute"
  },
  "resourceType": {
    "value": "Microsoft.HybridCompute/machines/extensions",
    "localizedValue": "Microsoft.HybridCompute/machines/extensions"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-arc-onprem-servers/providers/Microsoft.HybridCompute/machines/DC01-ONPREM/extensions/CustomScriptExtension",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T19:45:12.2841022Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-arc-onprem-servers/providers/Microsoft.HybridCompute/machines/DC01-ONPREM/extensions/CustomScriptExtension",
    "message": "Microsoft.HybridCompute/machines/extensions/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Arc-enabled servers REST API: Machine Extensions - Create Or Update](https://learn.microsoft.com/en-us/rest/api/hybridcompute/machine-extensions/create-or-update)
- [Azure Arc-enabled servers: Security overview (extension allowlists/blocklists)](https://learn.microsoft.com/en-us/azure/azure-arc/servers/security-overview)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
- [MITRE ATT&CK T1072](https://attack.mitre.org/techniques/T1072/)
