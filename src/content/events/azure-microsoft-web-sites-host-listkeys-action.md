---
title: Microsoft.Web/sites/host/listKeys/action
description: "Retrieves Azure Functions host, master, and system keys."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - Web
tags: ["Azure", "Web"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Microsoft.Web RBAC operations & List Host Keys REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

The list host keys endpoint returns Azure Functions host-level key information, including the `_master` key and extension system keys. Host keys authorize function-level HTTP endpoints across the app; the master key also authorizes runtime administrative APIs. Per-function key retrieval is a distinct endpoint.

### Security Context

Unauthorized retrieval can expose credentials (`T1552`). Keys do not bypass App Service authentication, network restrictions, or application-specific checks. A host-key event is neither ARM administration nor proof that any function executed; legitimate management also retrieves keys.

### Log Source

Azure Activity Log, Administrative category, with official registered `operationName.value: Microsoft.Web/sites/host/listkeys/action` (all-lowercase `listkeys`; match `OperationNameValue` case-insensitively with `=~` in Log Analytics `AzureActivity`, which commonly uppercases operation strings). Inspect outcome and final state; request bodies and HTTP details are optional and export-dependent, and returned keys are never logged.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Functions host-key listing (`Microsoft.Web/sites/host/listkeys/action`; match case-insensitively via `=~` in `AzureActivity`). |
| `caller` | Principal retrieving host/master keys; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the Function App (or deployment slot) and `/host/default`. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`); secret keys are omitted. |
| `subscriptionId` | Affected Azure subscription; inspect `tenantId` for Entra tenant context. |
| `correlationId` | Correlates `listKeys` with parallel storage or App Configuration key-harvesting bursts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify the Function App/slot, caller, and approved key-retrieval purpose.
3. Inspect App Service authentication, private/public network access, runtime admin isolation, and relevant key rotation.
4. Correlate runtime administrative requests, function executions, and parallel [storage](/events/azure-microsoft-storage-storageaccounts-listkeys-action/) or [App Configuration key listings](/events/azure-microsoft-appconfiguration-configurationstores-listkeys-action/); do not copy live keys or code-bearing URLs into notes.

### Sample Event

**Synthetic scenario.** The sample records host-key retrieval for func-occamy-log-processor. No key values, internet reachability, authentication bypass, or invocation is shown.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Web/sites/host/listkeys/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/func-occamy-log-processor/host/default"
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
    "uti": "fnLk227ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100011011",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100011100",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:01:48.7421022Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100111011",
  "operationName": {
    "value": "Microsoft.Web/sites/host/listkeys/action",
    "localizedValue": "List Web App Host Keys"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Web",
    "localizedValue": "Microsoft.Web"
  },
  "resourceType": {
    "value": "Microsoft.Web/sites/host",
    "localizedValue": "Microsoft.Web/sites/host"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/func-occamy-log-processor/host/default",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:01:49.3052812Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/func-occamy-log-processor/host/default/listkeys",
    "message": "Microsoft.Web/sites/host/listkeys/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: Web Apps - List Host Keys](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/list-host-keys?view=rest-appservice-2024-11-01)
- [Azure Functions: Work with access keys](https://learn.microsoft.com/en-us/azure/azure-functions/function-keys-how-to)
- [Securing Azure Functions](https://learn.microsoft.com/en-us/azure/azure-functions/security-concepts)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
