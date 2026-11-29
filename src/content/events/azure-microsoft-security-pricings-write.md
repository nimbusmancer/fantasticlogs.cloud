---
title: Microsoft.Security/pricings/write
description: "Changes a Microsoft Defender for Cloud plan configuration at a supported scope."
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

Updates a Defender for Cloud plan’s `pricingTier` and, where applicable, `subPlan` or extension settings. `Free` and `Standard` indicate basic versus paid plan capabilities. Scope, inheritance, resource overrides, and individual feature configuration determine effective coverage; one plan change is not a blanket shutdown of every security product.

### Security Context

Unauthorized downgrade (`Standard` → `Free`) can impair cloud workload protection defenses (`T1685`). Approved subscription or licensing changes are common. A write of `Free` does not prove the previous tier was `Standard`, immediate sensor removal, or that separately licensed endpoint protection stopped.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Security/pricings/write`. Correlate `status`, `subStatus`, and final resource state; accepted asynchronous requests may still fail. Request bodies and HTTP details are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Defender plan pricing write (`Microsoft.Security/pricings/write`). |
| `caller` | Principal modifying the Defender plan tier; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Scope (subscription or resource) and targeted Defender plan name (for example, `VirtualMachines`, `KeyVaults`, `StorageAccounts`, `Containers`). |
| `properties.requestbody` | Submitted `pricingTier` (`Free` vs. `Standard`), `subPlan`, and `extensions` flags when exported. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `correlationId` | Correlates plan downgrades with alert suppression rules or diagnostic-setting deletions. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved change ticket.
2. Compare the complete prior/new plan, scope, subplan, and extension settings with approval.
3. Inspect resource-level effective pricing, inheritance/enforcement, and companion [alert suppression rules](/events/azure-microsoft-security-alertssuppressionrules-write/), [auto-provisioning changes](/events/azure-microsoft-security-autoprovisioningsettings-write/), or [security solution deletions](/events/azure-microsoft-security-securitysolutions-delete/).
4. Correlate endpoint state and detection/assessment changes before claiming a specific protection stopped.

### Sample Event

**Synthetic scenario.** The sample writes pricingTier Free for VirtualMachines at subscription scope. No prior tier, resource override, sensor state, or actual alert loss is shown.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Security/pricings/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Security/pricings/VirtualMachines"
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
    "uti": "secPri215ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100101010",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100101011",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:32:18.5028104Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100101100",
  "operationName": {
    "value": "Microsoft.Security/pricings/write",
    "localizedValue": "Create or Update Pricing"
  },
  "resourceGroupName": "",
  "resourceProviderName": {
    "value": "Microsoft.Security",
    "localizedValue": "Microsoft.Security"
  },
  "resourceType": {
    "value": "Microsoft.Security/pricings",
    "localizedValue": "Microsoft.Security/pricings"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Security/pricings/VirtualMachines",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T17:32:19.0492881Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Security/pricings/VirtualMachines",
    "message": "Microsoft.Security/pricings/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"properties\":{\"pricingTier\":\"Free\"}}"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: Defender for Cloud Pricings - Update](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings/update?view=rest-defenderforcloud-2024-01-01)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
