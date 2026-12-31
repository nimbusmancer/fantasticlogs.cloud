---
title: Microsoft.Insights/diagnosticSettings/write
description: "Creates or modifies an Azure Monitor diagnostic setting on a subscription, management group, or resource—enabling stealthy log-category removal or sink redirection."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: Azure
service: Azure - Monitor
tags: ["Azure", "Monitor", "Diagnostic Settings"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Diagnostic Settings & Resource Graph supported tables docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log request-body omission for diagnosticSettings/write awaits lab capture."
---

### Event

Creates or overwrites an Azure Monitor diagnostic setting (`Microsoft.Insights/diagnosticSettings/write`) on an Azure resource (Key Vault, Storage, AKS, Bastion, SQL), management group, or subscription (`ActivityLog` export). Unlike `diagnosticSettings/delete`, an overwrite can silently flip critical categories (`AuditEvent`, `Administrative`, `Security`, `kube-audit-admin`, `StorageRead`) from `enabled: true` to `enabled: false`, or redirect the destination `workspaceId` / `eventHubAuthorizationRuleId` away from the production SIEM. Microsoft Entra ID tenant diagnostic settings (`SignInLogs`, `AuditLogs`, `MicrosoftGraphActivityLogs`) use a separate tenant-level resource provider (`microsoft.aadiam/diagnosticSettings/write` and `/delete`), not `Microsoft.Insights/diagnosticSettings/write`.

### Security Context

Editing diagnostic settings in place is a stealthier cloud logging impairment technique than `diagnosticSettings/delete` (`T1685.002`), directly mirroring AWS `UpdateTrail` / `PutEventSelectors` and GCP `UpdateSink`. Security teams frequently alert on `diagnosticSettings/delete` while ignoring `diagnosticSettings/write`, allowing an adversary to keep the diagnostic setting resource present while stripping out `Administrative`, `AuditEvent`, or `StorageRead` log categories. Because landing-zone Azure Policies (`DeployIfNotExists`) and Terraform legitimately create and reconcile diagnostic settings, prioritize writes on existing subscription, Key Vault, Storage, or AKS settings by interactive users or non-IaC principals and compare the live setting against IaC/Git baselines or Azure Policy compliance.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Insights/diagnosticSettings/write`. Because `AzureActivity` does not reliably include the modified `logs[]` array or destination `workspaceId`—and `Microsoft.Insights/diagnosticSettings` is an extension/proxy resource **not** indexed in Azure Resource Graph (`resources` / `ResourceChanges`)—inspect the live configuration directly via `az monitor diagnostic-settings show --resource <resourceId> --name <name>` (or `az monitor diagnostic-settings subscription show --name <name>` for subscription-level settings) and compare against IaC/Git baselines, prior `AzureActivity` records, and Log Analytics `Usage` drops. **Entra ID blind spot:** tenant-level Microsoft Entra ID diagnostic settings emit `microsoft.aadiam/diagnosticSettings/write` (and `/delete`) in tenant-level Directory Activity Logs rather than subscription-scoped `AzureActivity`—collect tenant-level Directory Activity separately so Entra log-export tampering is not missed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Diagnostic setting creation or silent overwrite (`Microsoft.Insights/diagnosticSettings/write`). |
| `caller` | Principal modifying telemetry routing; distinguish landing-zone Policy/Terraform identities from interactive callers. |
| `resourceId` | Identifies the exact protected resource or subscription AND the modified diagnostic setting name. |
| `claims.ipaddr` | Source IP issuing the change; correlate with `claims.appid` and Entra sign-in logs. |
| `subStatus.value` | `PUT diagnosticSettings` returns HTTP `200 OK` for both initial creation and in-place updates; correlate prior `AzureActivity` history, IaC/Git state, or Azure Policy compliance (not Resource Graph `ResourceChanges`, which does not index `diagnosticSettings`) to distinguish new settings from edits. |
| `correlationId` | Correlates stealthy log blinding with immediately following Key Vault, AKS, or Storage operations. |

### What to Investigate

1. Inspect the modified diagnostic setting (`az monitor diagnostic-settings show --resource <resourceId> --name <name>`, or `az monitor diagnostic-settings subscription show --name <name>` for subscription-level settings) and diff against IaC/Git baselines to verify whether critical log categories (`AuditEvent`, `Administrative`, `Security`, `StorageRead`, `kube-audit-admin`) were toggled `enabled: false` or whether `workspaceId` / `storageAccountId` was repointed.
2. Check for companion telemetry-blinding actions: [diagnosticSettings/delete](/events/azure-microsoft-insights-diagnosticsettings-delete/), [Sentinel data connector deletions](/events/azure-microsoft-securityinsights-dataconnectors-delete/), [Activity Log alert deletions](/events/azure-microsoft-insights-activitylogalerts-delete/), or [Storage logging disablement](/events/azure-microsoft-storage-storageaccounts-stoplogging-action/).
3. Check the Log Analytics workspace's `Usage` / heartbeat tables for sudden ingestion drops from the target resource right after `eventTimestamp`.
4. Restore the hardened diagnostic setting configuration via IaC/Azure Policy and investigate all resource activity during the blind gap.

### Sample Event

**Synthetic scenario.** Draco overwrites the existing diagnostic setting (`send-kv-to-sentinel`) on `kv-bowtruckle-prod` via Azure CLI right before accessing Key Vault secrets. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.Insights/diagnosticSettings/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod/providers/Microsoft.Insights/diagnosticSettings/send-kv-to-sentinel"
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
    "uti": "diagWr006ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000051",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000052",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:19:40.8192044Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000053",
  "operationName": {
    "value": "Microsoft.Insights/diagnosticSettings/write",
    "localizedValue": "Create or Update Diagnostic Setting"
  },
  "resourceGroupName": "rg-bowtruckle-vault",
  "resourceProviderName": {
    "value": "Microsoft.Insights",
    "localizedValue": "Microsoft.Insights"
  },
  "resourceType": {
    "value": "Microsoft.Insights/diagnosticSettings",
    "localizedValue": "Microsoft.Insights/diagnosticSettings"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod/providers/Microsoft.Insights/diagnosticSettings/send-kv-to-sentinel",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:19:41.5019283Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-vault/providers/Microsoft.KeyVault/vaults/kv-bowtruckle-prod/providers/Microsoft.Insights/diagnosticSettings/send-kv-to-sentinel",
    "message": "Microsoft.Insights/diagnosticSettings/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Monitor REST API: Diagnostic Settings - Create Or Update](https://learn.microsoft.com/en-us/rest/api/monitor/diagnostic-settings/create-or-update)
- [Diagnostic settings in Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/diagnostic-settings)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
