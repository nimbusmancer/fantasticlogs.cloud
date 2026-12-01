---
title: Microsoft.OperationalInsights/workspaces/sharedKeys/action
description: "Retrieves primary and secondary shared keys for a Log Analytics workspace."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - Log Analytics
tags: ["Azure", "Log Analytics"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

The `sharedKeys` management endpoint returns workspace primary and secondary shared keys. With the workspace `customerId`, these can authenticate legacy HTTP Data Collector ingestion; they are not workspace query or ARM administration credentials. Support for that legacy API ended September 14, 2026, although Microsoft notes existing ingestion may still operate; its replacement uses the Logs Ingestion API and Entra RBAC via Data Collection Rules (DCRs).

### Security Context

Unauthorized key retrieval can expose credentials (`T1552`) and enable fabricated custom log ingestion where the legacy path is usable. It does not prove ingestion, overwrite existing records, or confer arbitrary write access to every table. Legitimate legacy integrations also retrieve keys.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.OperationalInsights/workspaces/sharedKeys/action`. This is a synchronous `POST /sharedKeys` (`200 OK`) operation—verify `status.value` (`Succeeded` vs. `Failed`) and `subStatus.value` (`OK`). Request bodies and HTTP details are optional and export-dependent, and secret key values are omitted.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Log Analytics shared-key listing (`Microsoft.OperationalInsights/workspaces/sharedKeys/action`). |
| `caller` | Principal retrieving the shared ingestion keys; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path naming the targeted Log Analytics workspace. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`); key values are omitted. |
| `subscriptionId` | Affected Azure subscription; inspect `tenantId` for Entra tenant context. |
| `correlationId` | Correlates key retrieval with parallel workspace tampering or other credential-listing bursts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Confirm retrieval approval and inventory remaining shared-key consumers and rotation dependencies.
3. Identify whether the legacy ingestion path is used and inspect its limits and workspace configuration (check companion [workspace deletion](/events/azure-microsoft-operationalinsights-workspaces-delete/) or [diagnostic-setting changes](/events/azure-microsoft-insights-diagnosticsettings-delete/)); do not infer that modern AMA uses these keys.
4. Correlate actual ingestion anomalies and migration status. Keep any returned keys out of investigation notes.

### Sample Event

**Synthetic scenario.** The sample records sharedKeys retrieval without returned values, a workspace customerId, or subsequent ingestion. The API path is sharedKeys, not getSharedKeys.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.OperationalInsights/workspaces/sharedKeys/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.OperationalInsights/workspaces/law-fantasticlogs-prod"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "puid": "1003200000000666",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "http://schemas.microsoft.com/identity/claims/wids": "e8611ab8-c189-46e8-94e1-60213ab1f814",
    "uti": "lawSk211ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100011110",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100011111",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:08:21.5128194Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100100000",
  "operationName": {
    "value": "Microsoft.OperationalInsights/workspaces/sharedKeys/action",
    "localizedValue": "List Workspace Shared Keys"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.OperationalInsights",
    "localizedValue": "Microsoft.OperationalInsights"
  },
  "resourceType": {
    "value": "Microsoft.OperationalInsights/workspaces",
    "localizedValue": "Microsoft.OperationalInsights/workspaces"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.OperationalInsights/workspaces/law-fantasticlogs-prod",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:08:22.0801724Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.OperationalInsights/workspaces/law-fantasticlogs-prod/sharedKeys",
    "message": "Microsoft.OperationalInsights/workspaces/sharedKeys/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: Log Analytics Shared Keys - Get Shared Keys](https://learn.microsoft.com/en-us/rest/api/loganalytics/shared-keys/get-shared-keys?view=rest-loganalytics-2025-07-01)
- [Azure Monitor HTTP Data Collector API (legacy)](https://learn.microsoft.com/en-us/previous-versions/azure/azure-monitor/logs/data-collector-api)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
