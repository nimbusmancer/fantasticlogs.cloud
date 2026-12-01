---
title: Microsoft.Logic/workflows/write
description: "Creates or updates an Azure Logic App (Consumption) workflow definition, triggers, HTTP actions, or Managed Identity bindings."
tactics:
  - execution
  - persistence
  - privilege-escalation
techniques:
  - T1648
  - T1546
  - T1548.005
csp: Azure
service: Azure - Logic Apps
tags: ["Azure", "Logic Apps", "Serverless"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for Logic Apps workflow writes awaits lab capture."
---

### Event

Creates a new Azure Logic App (Consumption) workflow or overwrites the JSON workflow definition of an existing Logic App (`Microsoft.Logic/workflows`). Logic App workflows can execute arbitrary outbound HTTP requests, invoke ARM and Microsoft Graph APIs using an attached Managed Identity or pre-authorized API Connection (Office 365, Teams, SQL, Sentinel playbooks), and run on recurring schedules or unauthenticated HTTP webhook triggers (`listCallbackUrl`).

### Security Context

Abusing Azure Logic Apps—especially Microsoft Sentinel SOAR playbooks or automation workflows attached to high-privilege Managed Identities—is a well-documented serverless execution (`T1648`), event-triggered persistence (`T1546`), and privilege-escalation (`T1548.005`) vector. A `Logic App Contributor` or `Contributor` who modifies an existing Logic App inherits its already-granted Managed Identity roles and OAuth API connections, allowing them to call ARM or Graph endpoints or exfiltrate outputs to an external webhook via an HTTP action. Logic App Standard workflows instead run on App Service (`Microsoft.Web/sites/config/write`). Normal SOAR playbook development and business workflow updates emit this event routinely.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Logic/workflows/write`. Because Activity Logs do not store the full workflow JSON definition, inspect the workflow version history in ARM (`Microsoft.Logic/workflows/versions`) and enable Logic Apps `WorkflowRuntime` diagnostic logs to inspect action executions.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Logic App workflow creation or overwrite (`Microsoft.Logic/workflows/write`). |
| `caller` | Principal modifying the workflow; verify authorized DevOps/SOAR engineer or CI/CD service principal. |
| `resourceId` | Full ARM path naming the targeted Logic App workflow and resource group. |
| `claims.ipaddr` | Source IP issuing the write; pair with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK` / `Created`). |
| `correlationId` | Correlates workflow modification with `listCallbackUrl/action`, API connection writes, or Managed Identity assignments. |

### What to Investigate

1. Diff the current and previous workflow versions (`Microsoft.Logic/workflows/versions`) for newly added HTTP actions pointing to external domains, ARM/Graph REST calls using Managed Identity auth, recurrence triggers, or new HTTP webhook triggers.
2. Check whether the Logic App has a privileged system-assigned or user-assigned Managed Identity (or pre-consented `Microsoft.Web/connections` OAuth connectors such as Office 365 or Sentinel) and audit [Managed Identity sign-ins](/events/azure-entra-signinlogs-managedidentity/) immediately after the edit.
3. Search `AzureActivity` for companion `Microsoft.Logic/workflows/triggers/listCallbackUrl/action` (retrieving the SAS-authenticated trigger URL) or [user-assigned identity assignment](/events/azure-microsoft-managedidentity-userassignedidentities-assign-action/) events.
4. Review `AzureDiagnostics` (`Category == "WorkflowRuntime"`) for recent trigger fires and outbound HTTP action status codes.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy updating the workflow definition of `la-secops-playbook-triage` inside `rg-secops-sentinel` via Azure CLI.

Exact field presence, `subStatus` values (`OK` vs. `Created`), and `properties` serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Logic/workflows/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.Logic/workflows/la-secops-playbook-triage"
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
    "uti": "logWrk019ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000181",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000182",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:45:11.9024188Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000183",
  "operationName": {
    "value": "Microsoft.Logic/workflows/write",
    "localizedValue": "Create or Update Workflow"
  },
  "resourceGroupName": "rg-secops-sentinel",
  "resourceProviderName": {
    "value": "Microsoft.Logic",
    "localizedValue": "Microsoft.Logic"
  },
  "resourceType": {
    "value": "Microsoft.Logic/workflows",
    "localizedValue": "Microsoft.Logic/workflows"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.Logic/workflows/la-secops-playbook-triage",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:45:12.6012900Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000010",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.Logic/workflows/la-secops-playbook-triage",
    "message": "Microsoft.Logic/workflows/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000010"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Logic Apps REST API: Workflows - Create Or Update](https://learn.microsoft.com/en-us/rest/api/logic/workflows/create-or-update)
- [Azure Logic Apps: Monitor run status, review trigger history, and set up alerts](https://learn.microsoft.com/en-us/azure/logic-apps/monitor-workflows-collect-diagnostic-data)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
