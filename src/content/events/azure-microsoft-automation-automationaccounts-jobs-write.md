---
title: Microsoft.Automation/automationAccounts/jobs/write
description: "Creates an Azure Automation runbook job."
tactics:
  - execution
  - lateral-movement
techniques:
  - T1651
  - T1072
csp: Azure
service: Azure - Automation
tags: ["Azure", "Automation"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1 cross-cloud parity audit). Sample is synthetic; Activity Log requestbody inclusion and claims serialization await lab capture."
---

### Event

Submits a job for a runbook, with parameters and an optional `runOn` Hybrid Runbook Worker group. `runOn` names the worker group, not necessarily an individual host. Accepted job creation does not establish completion, which worker host executed it, or which credentials the code used.

### Security Context

Unauthorized runbook jobs can execute code via cloud administration and automation tooling (`T1651`, `T1072`), including pivoting laterally onto on-premises or private-network hosts enrolled as Hybrid Runbook Workers. Routine operations are common. The runbook name does not establish malicious script content, on-premises reachability, or credential dumping.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Automation/automationAccounts/jobs/write`. Inspect `status`/`subStatus` and related records; an accepted asynchronous request is not final resource-state evidence. Request and response bodies are optional and export-dependent. **Important logging caveats:** Automation Account Diagnostic Settings (`AuditEvent`, `JobLogs`, `JobStreams`) are **disabled by default** and must be explicitly routed to Log Analytics/Event Hub for execution output and job lifecycle telemetry. In addition, jobs triggered via **unauthenticated webhooks** or **Automation schedules** do not emit ARM `jobs/write` Activity Logs—monitoring `JobLogs`/`JobStreams` is required to close that blind spot.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM job-creation operation (`Microsoft.Automation/automationAccounts/jobs/write`). |
| `caller` | Principal submitting the runbook job; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Automation account and unique job GUID. |
| `properties.requestbody` | Submitted `runbook.name`, `parameters`, and optional `runOn` Hybrid Runbook Worker group when included. |
| `status.value` | Job-creation outcome (`Succeeded` / `Created`); follow runtime job status and streams separately. |
| `correlationId` | Correlates job submission with prior runbook modifications or webhook triggers. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Recover the exact published [runbook content](/events/azure-microsoft-automation-automationaccounts-runbooks-write/) and check for recent [webhook configuration](/events/azure-microsoft-automation-automationaccounts-webhooks-write/).
3. Resolve worker-group membership, execution identity (Automation Managed Identity or stored credentials), dependencies, and effective permissions.
4. Follow Automation `JobLogs`/`JobStreams`, worker host telemetry, and resource effects. A metadata [credential read](/events/azure-microsoft-automation-automationaccounts-credentials-read/) does not prove password disclosure.

### Sample Event

**Synthetic scenario.** The sample submits Backup-OffSite to a Hybrid Runbook Worker group. It contains neither runbook code nor evidence of credential extraction.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Automation/automationAccounts/jobs/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation/jobs/90000000-0000-4000-8000-000010001000"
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
  "correlationId": "90000000-0000-4000-8000-000010001000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010001001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T21:08:32.7382194Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010001010",
  "operationName": {
    "value": "Microsoft.Automation/automationAccounts/jobs/write",
    "localizedValue": "Create or Update an Azure Automation job"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Automation",
    "localizedValue": "Microsoft.Automation"
  },
  "resourceType": {
    "value": "Microsoft.Automation/automationAccounts/jobs",
    "localizedValue": "Microsoft.Automation/automationAccounts/jobs"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation/jobs/90000000-0000-4000-8000-000010001000",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T21:08:33.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "requestbody": "{\"properties\":{\"runbook\":{\"name\":\"Backup-OffSite\"},\"parameters\":{},\"runOn\":\"hybrid-worker-occamy-01\"}}",
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation/jobs/90000000-0000-4000-8000-000010001000",
    "message": "Microsoft.Automation/automationAccounts/jobs/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010001011",
    "clientIpAddress": "203.0.113.66",
    "method": "PUT",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Automation/automationAccounts/aa-occamy-automation/jobs/90000000-0000-4000-8000-000010001000?api-version=2023-11-01"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: Automation Job - Create](https://learn.microsoft.com/en-us/rest/api/automation/job/create?view=rest-automation-2024-10-23)
- [Azure Automation: Manage credentials](https://learn.microsoft.com/en-us/azure/automation/shared-resources/credentials)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1072](https://attack.mitre.org/techniques/T1072/)
- [MITRE ATT&CK T1651](https://attack.mitre.org/techniques/T1651/)
