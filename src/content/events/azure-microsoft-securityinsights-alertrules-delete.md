---
title: Microsoft.SecurityInsights/alertRules/delete
description: "Deletes a Microsoft Sentinel analytics detection rule from a Log Analytics workspace."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: Azure
service: Azure - Microsoft Sentinel
tags: ["Azure", "Microsoft Sentinel", "SIEM"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log resourceId nesting for SecurityInsights alertRules/delete awaits lab capture."
---

### Event

Permanently deletes a Microsoft Sentinel scheduled, NRT (Near-Real-Time), Fusion, or Microsoft Security analytics rule attached to a Log Analytics workspace (`Microsoft.OperationalInsights/workspaces/.../providers/Microsoft.SecurityInsights/alertRules/...`). Once deleted, the rule stops generating Sentinel alerts and incidents.

### Security Context

Deleting Sentinel analytics rules blinds SOC detections prior to noisy lateral movement, credential harvesting, or data exfiltration (`T1685`). An adversary with `Microsoft Sentinel Contributor`, `Contributor`, or `Owner` on the security workspace can remove targeted rules (or disable them via `Microsoft.SecurityInsights/alertRules/write` with `enabled: false`) to evade alerting while keeping the workspace and data connectors running. Detection-as-code CI/CD deployments and SOC rule tuning legitimately delete or replace rules, so enforce strict RBAC separation on the Sentinel subscription and alert on interactive or unexpected callers.

### Log Source

Azure Activity Log (`Administrative` category) for the subscription hosting the Microsoft Sentinel Log Analytics workspace, with `operationName.value: Microsoft.SecurityInsights/alertRules/delete`. Also monitor companion `Microsoft.SecurityInsights/alertRules/write` (which can silently disable a rule or add attacker exclusions) and `SentinelAudit` workspace logs if enabled.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Microsoft Sentinel analytics rule deletion (`Microsoft.SecurityInsights/alertRules/delete`). |
| `caller` | Principal deleting the SIEM rule; verify SOC detection-as-code pipeline or approved Sentinel Engineer. |
| `resourceId` | Full ARM path naming the targeted Log Analytics workspace and deleted `alertRules` GUID. |
| `claims.ipaddr` | Source IP issuing the deletion; correlate with `claims.appid` (Portal/CLI vs. automated DevOps runner). |
| `subscriptionId` | Security subscription hosting Sentinel (`20000000-0000-4000-8000-000000000010` in the sample). |
| `correlationId` | Correlates bulk rule deletions with connector removals or workspace tampering. |

### What to Investigate

1. Resolve the deleted rule GUID in `resourceId` against your Sentinel Content Hub / Git detection repository or `SentinelAudit` history to determine which detection capability was blinded.
2. Check for simultaneous SIEM impairment events: [Sentinel data connector deletions](/events/azure-microsoft-securityinsights-dataconnectors-delete/), [Activity Log alert deletions](/events/azure-microsoft-insights-activitylogalerts-delete/), [diagnostic settings deletions](/events/azure-microsoft-insights-diagnosticsettings-delete/), [Log Analytics workspace deletions](/events/azure-microsoft-operationalinsights-workspaces-delete/), or [Defender alert suppression rules](/events/azure-microsoft-security-alertssuppressionrules-write/).
3. Inspect `Microsoft.SecurityInsights/alertRules/write` and `Microsoft.SecurityInsights/automationRules/write` by the same caller for silent rule disablement or auto-closing incident playbooks.
4. Immediately redeploy the analytics rule from source control and retroactively run its KQL query across the blind window.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy deleting a Sentinel analytics rule inside the `law-secops-sentinel` workspace via Azure CLI.

Exact field presence, `resourceType` casing, and `properties` payload serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.SecurityInsights/alertRules/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/alertRules/60000000-0000-4000-8000-000033001101"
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
    "uti": "sentAr016ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000151",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000152",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:35:21.4820193Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000153",
  "operationName": {
    "value": "Microsoft.SecurityInsights/alertRules/delete",
    "localizedValue": "Delete Alert Rule"
  },
  "resourceGroupName": "rg-secops-sentinel",
  "resourceProviderName": {
    "value": "Microsoft.SecurityInsights",
    "localizedValue": "Microsoft.SecurityInsights"
  },
  "resourceType": {
    "value": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
    "localizedValue": "Microsoft.OperationalInsights/workspaces/providers/alertRules"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/alertRules/60000000-0000-4000-8000-000033001101",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:35:22.1048291Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000010",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/alertRules/60000000-0000-4000-8000-000033001101",
    "message": "Microsoft.SecurityInsights/alertRules/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000010"
  },
  "relatedEvents": []
}
```

### Sources

- [Microsoft Sentinel REST API: Alert Rules - Delete](https://learn.microsoft.com/en-us/rest/api/securityinsights/alert-rules/delete)
- [Microsoft Sentinel: Audit Microsoft Sentinel queries and activities](https://learn.microsoft.com/en-us/azure/sentinel/audit-sentinel-data)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
