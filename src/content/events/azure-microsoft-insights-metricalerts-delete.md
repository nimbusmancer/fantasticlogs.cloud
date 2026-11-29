---
title: Microsoft.Insights/metricAlerts/delete
description: "Deletes an Azure Monitor metric alert rule."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: Azure
service: Azure - Monitor
tags: ["Azure", "Monitor"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

Removes the specified metric alert rule. Metric collection and historical metric data are separate from the rule; deletion does not by itself disable either.

### Security Context

Unauthorized removal can impair defensive alerting (`T1685`). Approved cleanup is common. A CPU-related rule name does not demonstrate cryptocurrency mining or identify the actual threshold and resources.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Insights/metricAlerts/delete`. Inspect `status`/`subStatus` and related records; asynchronous acceptance is not final resource-state evidence. Request bodies are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM metric alert rule deletion (`Microsoft.Insights/metricAlerts/delete`). |
| `caller` | Principal deleting the metric alert; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the deleted metric alert rule and resource group. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `subscriptionId` | Affected Azure subscription; inspect `tenantId` for Entra tenant context. |
| `correlationId` | Correlates metric alert deletion with companion Activity Log alert or diagnostic-setting removals. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Recover monitored scopes, metric criteria, evaluation settings, enabled state, and action groups.
3. Verify approved changes and check for parallel [Activity Log alert deletions](/events/azure-microsoft-insights-activitylogalerts-delete/) or [diagnostic setting deletions](/events/azure-microsoft-insights-diagnosticsettings-delete/).
4. Compare later metrics and workload evidence with actual alert coverage; do not invent a subsequent malicious workload.

### Sample Event

**Synthetic scenario.** The sample deletes phoenix-vm-cpu-spike-alert. No prior rule definition or subsequent workload activity is shown.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Insights/metricAlerts/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-phoenix-dr/providers/Microsoft.Insights/metricAlerts/phoenix-vm-cpu-spike-alert"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "aud": "https://management.core.windows.net/",
    "iss": "https://sts.windows.net/10000000-0000-4000-8000-000000000001/",
    "iat": "1776273600",
    "nbf": "1776273600",
    "exp": "1776277200",
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "appidacr": "0",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "puid": "1003200000000666",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "http://schemas.microsoft.com/identity/claims/wids": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "uti": "metricDel201ExampleUt",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000011111101",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000011111110",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:41:33.7218845Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000011111111",
  "operationName": {
    "value": "Microsoft.Insights/metricAlerts/delete",
    "localizedValue": "Delete metricAlerts"
  },
  "resourceGroupName": "rg-phoenix-dr",
  "resourceProviderName": {
    "value": "Microsoft.Insights",
    "localizedValue": "Microsoft Insights"
  },
  "resourceType": {
    "value": "Microsoft.Insights/metricAlerts",
    "localizedValue": "Microsoft.Insights/metricAlerts"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-phoenix-dr/providers/Microsoft.Insights/metricAlerts/phoenix-vm-cpu-spike-alert",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T17:41:34.1102554Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-phoenix-dr/providers/Microsoft.Insights/metricAlerts/phoenix-vm-cpu-spike-alert",
    "message": "Microsoft.Insights/metricAlerts/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: Metric Alerts - Delete](https://learn.microsoft.com/en-us/rest/api/monitor/metric-alerts/delete?view=rest-monitor-2024-03-01-preview)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
