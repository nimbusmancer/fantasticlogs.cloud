---
title: Microsoft.SecurityInsights/dataConnectors/delete
description: "Disconnects or deletes a Microsoft Sentinel data connector, halting ingestion of security telemetry into the SIEM workspace."
tactics:
  - defense-impairment
techniques:
  - T1685.002
csp: Azure
service: Azure - Microsoft Sentinel
tags: ["Azure", "Microsoft Sentinel", "SIEM"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Sentinel data connectors & connect-azure-activity docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log resourceId nesting for SecurityInsights dataConnectors/delete awaits lab capture."
---

### Event

Removes a Microsoft Sentinel data connector (`Microsoft.SecurityInsights/dataConnectors`) from a Log Analytics workspace, disconnecting ingestion of cloud audit, identity, endpoint, or SaaS logs (such as Entra ID `AzureActiveDirectory`, Microsoft Defender XDR, AWS CloudTrail, or Office 365). Removing a connector immediately creates a telemetry blind spot for all Sentinel analytics rules relying on those tables. Note that the modern Sentinel **Azure Activity** connector is implemented via Azure Policy and subscription diagnostic settings (`Microsoft.Insights/diagnosticSettings`), not a `Microsoft.SecurityInsights/dataConnectors` resource.

### Security Context

Disconnecting SIEM data connectors disables cloud logging at the collection pipeline (`T1685.002`) without deleting the underlying workspace itself—making it quieter than destroying the entire Log Analytics workspace while achieving complete blindness for targeted log streams. Because Sentinel ingestion connectors are rarely deleted in production outside planned migrations (for example, migrating legacy connectors to Codeless Connector Framework / Data Collection Rules), any unscheduled deletion is a high-severity incident indicator.

### Log Source

Azure Activity Log (`Administrative` category) on the subscription containing the Microsoft Sentinel workspace, with `operationName.value: Microsoft.SecurityInsights/dataConnectors/delete`. Also monitor `Microsoft.Insights/dataCollectionRules/delete` and `Microsoft.Insights/dataCollectionRuleAssociations/delete` for DCR-based ingestion pipelines, `Microsoft.Insights/diagnosticSettings/delete`, `diagnosticSettings/write`, and `Microsoft.Authorization/policyAssignments/delete` for the Azure Policy-backed Azure Activity connector, and tenant-level `microsoft.aadiam/diagnosticSettings/delete` for Entra ID exports.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Sentinel telemetry ingestion disconnect (`Microsoft.SecurityInsights/dataConnectors/delete`). |
| `caller` | Principal disconnecting the telemetry pipeline; confirm against approved SOC/SIEM engineering changes. |
| `resourceId` | ARM path identifying the targeted Sentinel Log Analytics workspace and the removed `dataConnectors` GUID. |
| `claims.ipaddr` | Source IP issuing the disconnect; pair with `claims.appid` and Entra sign-in records. |
| `status.value` | Recorded outcome (`Succeeded` vs. `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates connector removal with parallel analytics-rule or diagnostic-setting deletions. |

### What to Investigate

1. Identify which telemetry source (Entra ID, Defender XDR, Office 365, AWS CloudTrail, etc.) the deleted `dataConnectors` GUID ingested by checking ingestion drops in `Usage` / heartbeat tables and IaC configs.
2. Check for companion log/detection tampering: [Sentinel analytics rule deletions](/events/azure-microsoft-securityinsights-alertrules-delete/), [diagnostic settings deletions](/events/azure-microsoft-insights-diagnosticsettings-delete/), [Log Analytics workspace deletions](/events/azure-microsoft-operationalinsights-workspaces-delete/), and [Defender auto-provisioning changes](/events/azure-microsoft-security-autoprovisioningsettings-write/).
3. Remember that if the attacker disconnected the Entra ID connector (`AzureActiveDirectory`, or tenant `microsoft.aadiam/diagnosticSettings/delete`)—or separately broke the Azure Policy-backed Azure Activity diagnostic setting—subsequent activity in that stream will stop flowing into Sentinel; query the native Entra ID portal, subscription Activity Log blade, or backup Storage/Event Hubs sink directly to reconstruct actions during the gap.
4. Reconnect the data connector immediately and review workspace RBAC permissions (`Microsoft Sentinel Contributor`, `Owner`).

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy deleting a Microsoft Sentinel data connector (`60000000-0000-4000-8000-000033002201`) from `law-secops-sentinel`.

Exact field presence, `resourceType` casing, and `properties` serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.SecurityInsights/dataConnectors/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/dataConnectors/60000000-0000-4000-8000-000033002201"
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
    "uti": "sentDc017ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000161",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000162",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:36:04.1190482Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000163",
  "operationName": {
    "value": "Microsoft.SecurityInsights/dataConnectors/delete",
    "localizedValue": "Delete Data Connector"
  },
  "resourceGroupName": "rg-secops-sentinel",
  "resourceProviderName": {
    "value": "Microsoft.SecurityInsights",
    "localizedValue": "Microsoft.SecurityInsights"
  },
  "resourceType": {
    "value": "Microsoft.OperationalInsights/workspaces/providers/dataConnectors",
    "localizedValue": "Microsoft.OperationalInsights/workspaces/providers/dataConnectors"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/dataConnectors/60000000-0000-4000-8000-000033002201",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:36:04.8819204Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000010",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/dataConnectors/60000000-0000-4000-8000-000033002201",
    "message": "Microsoft.SecurityInsights/dataConnectors/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000010"
  },
  "relatedEvents": []
}
```

### Sources

- [Microsoft Sentinel REST API: Data Connectors - Delete](https://learn.microsoft.com/en-us/rest/api/securityinsights/data-connectors/delete)
- [Microsoft Sentinel: Data connectors overview](https://learn.microsoft.com/en-us/azure/sentinel/connect-data-sources)
- [MITRE ATT&CK T1685.002](https://attack.mitre.org/techniques/T1685/002/)
