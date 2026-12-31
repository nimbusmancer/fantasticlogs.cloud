---
title: Azure Bastion Session Connect (BastionAuditLogs)
description: "Records an SSH or RDP remote session established to a private Azure Virtual Machine through Azure Bastion."
tactics:
  - lateral-movement
techniques:
  - T1021.008
csp: Azure
service: Azure - Bastion
tags: ["Azure", "Bastion"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; MicrosoftAzureBastionAuditLogs column casing and OperationName values for Portal vs. native-client tunnels await lab capture."
---

### Event

Records the establishment of a browser-based or native-client (`az network bastion ssh` / `rdp` / `tunnel`) remote session through Azure Bastion to a target Virtual Machine's private IP over SSH (`22`) or RDP (`3389`), without exposing public SSH/RDP ports on the VM. Companion `Microsoft.Network/BastionHost/disconnect` entries log session termination.

### Security Context

Azure Bastion is Azure's cloud-native remote administration proxy (`T1021.008`, analogous to AWS SSM Session Manager and GCP IAP TCP Forwarding). If an adversary compromises a cloud user with `Reader` on the VM, `Reader` on the VM NIC, and `Reader` on the Bastion resource—plus valid guest SSH keys, local credentials, or Entra SSH login—they can pivot seamlessly from the Azure control plane straight into private VNet Virtual Machines without touching external firewalls or VPNs. Bastion audit logs record session metadata (who connected, client IP, target VM, protocol, guest username) but do **not** capture interactive commands unless Bastion Session Recording (Premium SKU) or guest OS auditing is enabled. Routine sysadmin maintenance uses Bastion heavily; alert on unexpected `ClientIpAddress` values, off-hours sessions, native-client tunneling to sensitive Tier-0 VMs, or Bastion logins right after SSH key or credential changes.

### Log Source

Azure Bastion resource logs (Diagnostic Settings category `BastionAuditLogs`), routed via Diagnostic Settings on the `Microsoft.Network/bastionHosts` resource exclusively to the resource-specific **`MicrosoftAzureBastionAuditLogs`** table in Log Analytics (not legacy `AzureDiagnostics`; `MicrosoftAzureBastionAuditLogs` uses `Type: "MicrosoftAzureBastionAuditLogs"` and has no `Category` column). **Not enabled by default:** Diagnostic Settings must be explicitly configured on every Azure Bastion host.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `Type` | Resource-specific table identifier (`MicrosoftAzureBastionAuditLogs`; `BastionAuditLogs` is the Diagnostic Settings category name, not a table column). |
| `OperationName` | Session lifecycle action (`Microsoft.Network/BastionHost/connect` vs. `Microsoft.Network/BastionHost/disconnect`). |
| `UserEmail` | Entra ID user email/UPN initiating the Bastion session when populated (check first before falling back to IP/time sign-in correlation). |
| `UserName` | Guest OS account name used to authenticate to the target VM (may be a generic local admin such as `azureuser` or `Administrator`). |
| `TunnelId` | Unique session/tunnel identifier linking `connect`, `disconnect`, and session-recording events. |
| `Protocol` | Remote protocol tunneled (`ssh` or `rdp`). |
| `ClientIpAddress` | Client source IP initiating the Bastion session (paired with `ClientPort`). |
| `TargetResourceId` | Full ARM resource ID of the target Virtual Machine (paired with private `TargetVMIPAddress`). |
| `SessionStartTime` | Timestamp the remote tunnel opened; correlate with guest OS `/var/log/auth.log` or Windows Security Event `4624`. |

### What to Investigate

1. Check `UserEmail` and `TunnelId` first to identify the Entra principal and pair matching `connect`/`disconnect` records; where `UserEmail` is absent (for example, shareable links or native-client flows), correlate `ClientIpAddress` and `SessionStartTime` with [Entra interactive sign-ins](/events/azure-entra-signinlogs-interactive/).
2. Check for preceding control-plane credential or access prep on the target VM: [SSH public key writes](/events/azure-microsoft-compute-sshpublickeys-write/), [VM extensions](/events/azure-microsoft-compute-virtualmachines-extensions-write/), [VM Run Command](/events/azure-microsoft-compute-virtualmachines-runcommand-action/), [Serial Console connections](/events/azure-microsoft-serialconsole-serialports-connect-action/), or `Microsoft.Network/bastionHosts/createShareableLinks/action`.
3. Inspect guest OS authentication logs (`4624`/`4688` on Windows, `sshd`/auditd on Linux) on `TargetVMIPAddress` during the session window (`connect` through `disconnect`), and review Defender for Servers / EDR telemetry.
4. Audit [Managed Identity sign-ins](/events/azure-entra-signinlogs-managedidentity/) for the target VM's Managed Identity to check for IMDS token theft during the interactive session.

### Sample Event

**Synthetic scenario.** The sample records an SSH Bastion session (`Microsoft.Network/BastionHost/connect`) from an external client IP (`203.0.113.66`) into private VM `vm-occamy-jump01` (`10.20.4.15`) as guest user `azureadmin`.

Exact field presence, `OperationName` casing, and native-client `tunnel` event variations remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "TimeGenerated": "2026-04-15T19:15:33.1094822Z",
  "Type": "MicrosoftAzureBastionAuditLogs",
  "OperationName": "Microsoft.Network/BastionHost/connect",
  "Protocol": "ssh",
  "ResourceType": "VM",
  "UserEmail": "draco@fantasticlogs.cloud",
  "UserName": "azureadmin",
  "TunnelId": "90000000-0000-4000-8000-000600000011",
  "ClientIpAddress": "203.0.113.66",
  "ClientPort": 53812,
  "TargetResourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Compute/virtualMachines/vm-occamy-jump01",
  "TargetVMIPAddress": "10.20.4.15",
  "SessionStartTime": "2026-04-15T19:15:32.9841020Z",
  "Message": "Successfully Connected.",
  "_ResourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-network-hub/providers/Microsoft.Network/bastionHosts/bas-hub-prod",
  "TenantId": "70000000-0000-4000-8000-000000000001"
}
```

### Sources

- [Azure Bastion: Monitor and view diagnostic logs](https://learn.microsoft.com/en-us/azure/bastion/monitor-bastion)
- [Azure Bastion: Monitoring data reference](https://learn.microsoft.com/en-us/azure/bastion/monitor-bastion-reference)
- [Azure Monitor Logs table reference: MicrosoftAzureBastionAuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftazurebastionauditlogs)
- [MITRE ATT&CK T1021.008](https://attack.mitre.org/techniques/T1021/008/)
