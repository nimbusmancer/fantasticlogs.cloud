---
title: Microsoft.Security/alertsSuppressionRules/write
description: "Creates or updates a Defender for Cloud alert suppression rule."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: Azure
service: Azure - Microsoft Defender for Cloud
tags: ["Azure", "Microsoft Defender for Cloud"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody inclusion and claims serialization await lab capture."
---

### Event

An active matching suppression rule automatically dismisses Defender for Cloud alerts. Dismissed alerts remain available in the alert list; suppression does not delete the underlying event or uninstall protection. Inspect exact alert types, entity conditions, state, and expiry to determine coverage.

### Security Context

Unauthorized broad suppression can impair defenses (`T1685`). Approved false-positive tuning is common. A comment claiming a change ticket is not approval evidence, and creating a rule does not prove that any alert matched it.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Security/alertsSuppressionRules/write`. Correlate `status`, `subStatus`, and final resource state; accepted asynchronous requests may still fail. Request bodies and HTTP details are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Defender for Cloud alert suppression rule write (`Microsoft.Security/alertsSuppressionRules/write`). |
| `caller` | Principal creating or updating the suppression rule; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Subscription scope and suppression rule name. |
| `properties.requestbody` | Submitted `alertType` (flag wildcard `*`), `state` (`Enabled`), `expirationDateUtc`, `reason`, and `suppressionAlertsScope` conditions when exported. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` vs. `OK`). |
| `correlationId` | Correlates suppression rule creation with companion Defender plan or auto-provisioning downgrades. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify the change independently and compare previous/new `alertType`, scope conditions, enabled state, and expiration.
3. Confirm alert-type and entity-field values against actual alerts, inspect dismissed alerts, and check companion [Defender pricing changes](/events/azure-microsoft-security-pricings-write/), [auto-provisioning changes](/events/azure-microsoft-security-autoprovisioningsettings-write/), or [security solution deletions](/events/azure-microsoft-security-securitysolutions-delete/).
4. Review coverage gaps and overlapping controls; do not infer a subsequent RDP attack or assume all alerts vanished.

### Sample Event

**Synthetic scenario.** The sample uses the documented wildcard alert type with a specific source-IP condition and an illustrative expiry. It does not suppress every source or show a matched alert; this replaces the unverified RDPBruteForce type and host-field combination.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Security/alertsSuppressionRules/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Security/alertsSuppressionRules/suppress-test-source"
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
    "uti": "alSup213ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100100100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100100101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:32:01.7421005Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100100110",
  "operationName": {
    "value": "Microsoft.Security/alertsSuppressionRules/write",
    "localizedValue": "Create or update Alert Suppression Rule"
  },
  "resourceGroupName": "",
  "resourceProviderName": {
    "value": "Microsoft.Security",
    "localizedValue": "Microsoft.Security"
  },
  "resourceType": {
    "value": "Microsoft.Security/alertsSuppressionRules",
    "localizedValue": "Microsoft.Security/alertsSuppressionRules"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Security/alertsSuppressionRules/suppress-test-source",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T18:32:02.2128443Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Security/alertsSuppressionRules/suppress-test-source",
    "message": "Microsoft.Security/alertsSuppressionRules/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"properties\":{\"reason\":\"FalsePositive\",\"alertType\":\"*\",\"state\":\"Enabled\",\"expirationDateUtc\":\"2027-04-15T00:00:00Z\",\"comment\":\"Illustrative testing exception; approval must be verified independently\",\"suppressionAlertsScope\":{\"allOf\":[{\"field\":\"entities.ip.address\",\"in\":[\"203.0.113.66\"]}]}}}"
  },
  "relatedEvents": []
}
```

### Sources

- [Microsoft Defender for Cloud: Suppress alerts](https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-suppression-rules)
- [Azure REST API: Alerts Suppression Rules - Update](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/alerts-suppression-rules/update?view=rest-defenderforcloud-2019-01-01-preview)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
