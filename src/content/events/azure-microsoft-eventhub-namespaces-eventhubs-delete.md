---
title: Microsoft.EventHub/namespaces/eventhubs/delete
description: "Deletes an Event Hub entity within an Azure Event Hubs namespace."
tactics:
  - impact
  - defense-impairment
techniques:
  - T1485
  - T1685.002
csp: Azure
service: Azure - Event Hubs
tags: ["Azure", "Event Hubs"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

Deletes the specified Event Hub entity, not the entire namespace. Producers and consumers using that hub may lose their route or data access. Previously captured or exported data in other storage is separate, and deleting an export destination does not erase the source Activity Log.

### Security Context

Malicious deletion can cause data loss (`T1485`) or impair a confirmed security-log export route (`T1685.002`). A hub name alone does not prove SIEM impact. Approved retirement and migration use the same operation.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.EventHub/namespaces/eventhubs/delete`. Inspect `status`/`subStatus` and related records; asynchronous acceptance is not final resource-state evidence. Request bodies are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Event Hub entity deletion (`Microsoft.EventHub/namespaces/eventhubs/delete`). |
| `caller` | Principal deleting the Event Hub; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path identifying the parent Event Hubs namespace and deleted hub entity. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `httpRequest.clientIpAddress` | Client IP issuing the ARM `DELETE` request. |
| `correlationId` | Correlates hub deletion with companion diagnostic-setting removals or workspace deletions. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Recover the hub’s producer, consumer, capture, and [diagnostic-routing configuration](/events/azure-microsoft-insights-diagnosticsettings-delete/).
3. Confirm final deletion and actual producer/consumer failures, alternative destinations, and retained archives.
4. Measure the affected time window and data loss before claiming that all security monitoring stopped.

### Sample Event

**Synthetic scenario.** The sample deletes eh-occamy-activitylog. Its name suggests a purpose but no route configuration or downstream outage is included.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.EventHub/namespaces/eventhubs/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.EventHub/namespaces/evhns-occamy-prod/eventhubs/eh-occamy-activitylog"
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
  "correlationId": "90000000-0000-4000-8000-000011010000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000011010001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T23:08:42.5172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000011010010",
  "operationName": {
    "value": "Microsoft.EventHub/namespaces/eventhubs/delete",
    "localizedValue": "Delete Event Hub"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.EventHub",
    "localizedValue": "Microsoft.EventHub"
  },
  "resourceType": {
    "value": "Microsoft.EventHub/namespaces/eventhubs",
    "localizedValue": "Microsoft.EventHub/namespaces/eventhubs"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.EventHub/namespaces/evhns-occamy-prod/eventhubs/eh-occamy-activitylog",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T23:08:43.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.EventHub/namespaces/evhns-occamy-prod/eventhubs/eh-occamy-activitylog",
    "message": "Microsoft.EventHub/namespaces/eventhubs/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000011010011",
    "clientIpAddress": "203.0.113.66",
    "method": "DELETE",
    "url": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.EventHub/namespaces/evhns-occamy-prod/eventhubs/eh-occamy-activitylog?api-version=2024-01-01"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: Event Hubs - Delete](https://learn.microsoft.com/en-us/rest/api/eventhub/event-hubs/delete?view=rest-eventhub-2026-01-01)
- [Azure Monitor Activity Log overview](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
