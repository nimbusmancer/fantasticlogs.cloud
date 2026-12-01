---
title: Microsoft.Automation/automationAccounts/credentials/read
description: "Reads Azure Automation credential-asset metadata."
tactics:
  - discovery
techniques:
  - T1526
csp: Azure
service: Azure - Automation
tags: ["Azure", "Automation"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). ARM GET read operations are not emitted to the default Azure Activity Log; no native audit JSON fixture is fabricated."
---

### Event

The management-plane credential `GET` (`Microsoft.Automation/automationAccounts/credentials/read`) exposes metadata such as the asset name, username, and description — never the encrypted password. Retrieving a usable `PSCredential` inside a runbook via `Get-AutomationPSCredential` occurs in the runbook execution plane, not through this ARM `GET` API.

### Security Context

Enumerating Automation credential assets provides cloud service discovery (contextual `T1526`) by revealing stored asset names and target usernames that an attacker can later target from a malicious or hijacked runbook. Because this ARM read never returns password values, it is not credential-access (`T1552`/`T1555`) evidence on its own. Normal inventory and runbook maintenance read these assets; an asset named `OnPremDomainAdmin` does not prove domain-admin rights or network connectivity.

### Log Source

This is an ARM RBAC permission / REST `GET` operation, **not a native Azure Activity Log event**. Azure Activity Log records `write`, `delete`, and `action` control-plane operations, and does **not** emit records for standard ARM `GET` read requests. To monitor Automation credential lifecycle mutations (create/update/delete; `AuditEvent` does not log ARM `GET` reads) and runtime usage, enable Azure Automation resource diagnostic logs (`AuditEvent` and `JobLogs` categories routed to `AzureDiagnostics`) and monitor companion `Microsoft.Automation/automationAccounts/runbooks/write` and `jobs/write` Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `resourceId` | Targeted Automation account and credential asset name (when observed via diagnostic `AuditEvent` mutations or companion Activity logs). |
| `operationName` | Create/update/delete mutation recorded in Automation `AuditEvent` diagnostic logs when enabled, or companion `jobs/write` / `runbooks/write` in `AzureActivity`. |
| `caller` | Principal or managed identity accessing or modifying the Automation account (from companion Activity/Diagnostic logs). |
| `properties.userName` | REST API response metadata field (not emitted to `AzureActivity` or `AuditEvent`); returns username only and never password material. |

### What to Investigate

1. Do not build detection rules expecting `Microsoft.Automation/automationAccounts/credentials/read` in the default `AzureActivity` table — confirm whether Automation `AuditEvent` diagnostic logs or client/proxy telemetry are enabled.
2. Audit which identities hold `Microsoft.Automation/automationAccounts/credentials/read` and `runbooks/write` / `jobs/write` permissions on sensitive Automation accounts.
3. Correlate [runbook writes](/events/azure-microsoft-automation-automationaccounts-runbooks-write/) and [job executions](/events/azure-microsoft-automation-automationaccounts-jobs-write/) for scripts invoking `Get-AutomationPSCredential`.
4. Review Automation `JobLogs` / `JobStreams` and Hybrid Runbook Worker telemetry before asserting password extraction or downstream credential use.

### Sample Event

**No native Azure Activity Log emitted.** Azure Resource Manager does not emit subscription Activity Log records for standard `GET` read requests such as `GET .../automationAccounts/{name}/credentials/{credentialName}`, so no synthetic Activity Log JSON fixture is fabricated here. Use Azure Automation diagnostic settings (`AuditEvent` / `JobLogs`) and correlate [runbook writes](/events/azure-microsoft-automation-automationaccounts-runbooks-write/) and [job submissions](/events/azure-microsoft-automation-automationaccounts-jobs-write/) to detect abuse of stored credential assets.

### Sources

- [Azure REST API: Automation Credential - Get](https://learn.microsoft.com/en-us/rest/api/automation/credential/get?view=rest-automation-2024-10-23)
- [Azure Automation: Manage credentials](https://learn.microsoft.com/en-us/azure/automation/shared-resources/credentials)
- [Azure Monitor Activity Log overview](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
- [MITRE ATT&CK T1526](https://attack.mitre.org/techniques/T1526/)
