---
title: Microsoft.SecurityInsights/automationRules/delete
description: "Deletes a Microsoft Sentinel automation rule, disabling automated SOAR incident containment, enrichment, or paging workflows."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: Azure
service: Azure - Microsoft Sentinel
tags: ["Azure", "Microsoft Sentinel", "SIEM", "SOAR"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Sentinel audit-schema & automation rules docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log nested resourceId casing for SecurityInsights automationRules/delete awaits lab capture."
---

### Event

Permanently deletes a Microsoft Sentinel automation rule (`Microsoft.SecurityInsights/automationRules`) in a Log Analytics workspace. Sentinel automation rules automatically trigger SOAR Logic App playbooks (for example, revoking compromised Entra sessions, isolating VMs, paging on-call engineers) or route/tag high-severity incidents. Companion `Microsoft.SecurityInsights/watchlists/delete` and `automationRules/write` (which can create an attacker rule that auto-closes incidents as `BenignPositive`!) represent closely related SIEM-evasion actions.

### Security Context

Deleting Sentinel automation rules disables automated containment and SOC notification pipelines (`T1685`) while leaving analytics rules intact, buying an adversary crucial dwell time during an active intrusion. Watch equally closely for unauthorized `automationRules/write` calls adding silent auto-close rules, or `watchlists/delete` removing VIP/threat-intel watchlists used by detections.

### Log Source

Azure Activity Log (`Administrative` category) on the security subscription hosting Microsoft Sentinel, with `operationName.value: Microsoft.SecurityInsights/automationRules/delete` (also monitor `automationRules/write` and `watchlists/delete`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Sentinel SOAR automation rule deletion (`Microsoft.SecurityInsights/automationRules/delete`). |
| `caller` | Principal removing the automation rule; verify against SOC detection-as-code pipelines. |
| `resourceId` | Full ARM path naming the Sentinel Log Analytics workspace and deleted automation rule GUID. |
| `claims.ipaddr` | Source IP issuing the deletion; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` vs. `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates automation-rule removal with analytics-rule deletions, connector disconnects, or Logic App playbook edits. |

### What to Investigate

1. Identify which SOAR response or paging workflow the deleted automation rule GUID triggered via Git/IaC repositories, prior `AzureActivity` (`Microsoft.SecurityInsights/automationRules/write`) records, or historical `SentinelHealth` records filtered on `SentinelResourceType == "Automation Rule"` (when Sentinel health monitoring is enabled; note that `SentinelAudit` covers analytics rules only, not automation rules).
2. Check for parallel Sentinel and SOAR tampering: [Sentinel analytics rule deletions](/events/azure-microsoft-securityinsights-alertrules-delete/), [Sentinel data connector deletions](/events/azure-microsoft-securityinsights-dataconnectors-delete/), [Logic App playbook overwrites](/events/azure-microsoft-logic-workflows-write/), and `automationRules/write` (checking for rogue auto-close rules!).
3. Review Sentinel incidents generated during the gap window that may have gone un-paged or un-contained.
4. Restore the automation rule from source control and restrict `Microsoft Sentinel Contributor` access via PIM.

### Sample Event

**Synthetic scenario.** Draco deletes a Sentinel automation rule (`60000000-0000-4000-8000-000033003301`) inside `law-secops-sentinel` via Azure CLI. Exact `resourceType` casing remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.SecurityInsights/automationRules/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/automationRules/60000000-0000-4000-8000-000033003301"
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
    "uti": "sentAu005ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000041",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000042",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:33:04.5102914Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000043",
  "operationName": {
    "value": "Microsoft.SecurityInsights/automationRules/delete",
    "localizedValue": "Delete Automation Rule"
  },
  "resourceGroupName": "rg-secops-sentinel",
  "resourceProviderName": {
    "value": "Microsoft.SecurityInsights",
    "localizedValue": "Microsoft.SecurityInsights"
  },
  "resourceType": {
    "value": "Microsoft.OperationalInsights/workspaces/providers/automationRules",
    "localizedValue": "Microsoft.OperationalInsights/workspaces/providers/automationRules"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/automationRules/60000000-0000-4000-8000-000033003301",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:33:05.1184290Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000010",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000010/resourceGroups/rg-secops-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-secops-sentinel/providers/Microsoft.SecurityInsights/automationRules/60000000-0000-4000-8000-000033003301",
    "message": "Microsoft.SecurityInsights/automationRules/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000010"
  },
  "relatedEvents": []
}
```

### Sources

- [Microsoft Sentinel REST API: Automation Rules - Delete](https://learn.microsoft.com/en-us/rest/api/securityinsights/automation-rules/delete)
- [Automate threat response in Microsoft Sentinel with automation rules](https://learn.microsoft.com/en-us/azure/sentinel/automate-incident-handling-with-automation-rules)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
