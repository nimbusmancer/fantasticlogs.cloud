---
title: Microsoft.Automation/automationAccounts/webhooks/action
description: "Generates a URI for an Azure Automation webhook."
tactics:
  - persistence
techniques:
  - T1546
csp: Azure
service: Azure - Automation
tags: ["Azure", "Automation"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log schema & Automation Webhook docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

Microsoft’s Automation operation catalog defines `webhooks/action` as webhook URI generation. The corresponding management API is `POST` on the Automation account’s `webhooks/generateUri` endpoint, producing the unique secret bearer URL used when provisioning a webhook. It does not invoke a runbook, bind the URI to a runbook, or establish an executed job.

### Security Context

Unexpected URI generation is the immediate precursor step to unauthorized event-triggered persistence via an Automation webhook (contextual `T1546`), since creating a webhook requires first generating a bearer URI before binding it via `webhooks/write`. It is not execution evidence on its own, and approved webhook provisioning uses this same operation. Do not infer that the caller is always the Automation account identity.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Automation/automationAccounts/webhooks/action`. Inspect `status`/`subStatus` and related records; an accepted asynchronous request is not final resource-state evidence. Request and response bodies are optional and export-dependent, and the generated secret token URL is not written into Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM webhook URI generation (`Microsoft.Automation/automationAccounts/webhooks/action`). |
| `caller` | Principal generating the secret webhook URI; inspect `claims` for object ID and tenant context. |
| `resourceId` | Targeted Azure Automation account where the webhook URI is minted. |
| `httpRequest.uri` | Confirms the `POST .../webhooks/generateUri` endpoint (`parse_json(HTTPRequest).uri` in Log Analytics `AzureActivity`) and originating `httpRequest.clientIpAddress`. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates URI generation with the immediately following `webhooks/write` binding call. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify the actor’s authority and approved webhook provisioning request.
3. Correlate [webhook creation](/events/azure-microsoft-automation-automationaccounts-webhooks-write/) and [runbook updates](/events/azure-microsoft-automation-automationaccounts-runbooks-write/) without exposing any generated secret URL.
4. Use separate webhook/job evidence (such as [job submissions](/events/azure-microsoft-automation-automationaccounts-jobs-write/) and Automation `JobLogs`) to establish invocation; this operation alone says nothing about runbook execution.

### Sample Event

**Synthetic scenario.** The corrected sample illustrates an authenticated generateUri request by Draco. The returned URI is intentionally omitted. It replaces the unsupported anonymous-invocation/account-identity example.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Automation/automationAccounts/webhooks/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001"
  },
  "correlationId": "90000000-0000-4000-8000-000010010000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010010001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T21:18:42.7172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010010010",
  "operationName": {
    "value": "Microsoft.Automation/automationAccounts/webhooks/action",
    "localizedValue": "Generate a URI for an Azure Automation webhook"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Automation",
    "localizedValue": "Microsoft.Automation"
  },
  "resourceType": {
    "value": "Microsoft.Automation/automationAccounts",
    "localizedValue": "Microsoft.Automation/automationAccounts"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T21:18:43.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation",
    "message": "Microsoft.Automation/automationAccounts/webhooks/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010010011",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation/webhooks/generateUri?api-version=2024-10-23"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: Automation Operations - List](https://learn.microsoft.com/en-us/rest/api/automation/operations/list?view=rest-automation-2024-10-23)
- [Azure REST API: Automation Webhook - Generate Uri](https://learn.microsoft.com/en-us/rest/api/automation/webhook/generate-uri?view=rest-automation-2024-10-23)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
