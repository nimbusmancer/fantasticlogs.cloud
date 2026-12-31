---
title: Microsoft.Security/securitySolutions/delete
description: "Deletes a Microsoft.Security security solution resource."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: Azure
service: Azure - Microsoft Defender for Cloud
tags: ["Azure", "Microsoft Defender for Cloud"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Microsoft.Security RBAC operations docs; MITRE ATT&CK v19.1). Sample is synthetic; models active location-scoped Microsoft.Security/locations/securitySolutions/delete operation."
---

### Event

Microsoft’s RBAC resource provider operation catalog deprecates `Microsoft.Security/securitySolutions/delete` in favor of the active location-scoped operation **`Microsoft.Security/locations/securitySolutions/delete`** (targeting `.../providers/Microsoft.Security/locations/{ascLocation}/securitySolutions/{securitySolutionName}`). Both are distinct from `securityConnectors`, IoT security solutions, and endpoint extension removal. Effects depend on the actual solution and its integration; the operation name alone does not establish sensor uninstall or loss of a vendor’s alerts.

### Security Context

Unauthorized deletion can impair a confirmed security integration (contextual `T1685`). Approved decommissioning is also possible. The sample’s product-like resource name does not verify a real supported integration or its behavior.

### Log Source

Azure Activity Log, Administrative category. Hunt on **both** the active location-scoped `operationName.value: Microsoft.Security/locations/securitySolutions/delete` and the deprecated legacy `Microsoft.Security/securitySolutions/delete` so location-scoped deletions are not missed. Correlate `status`, `subStatus`, and final resource state; accepted asynchronous requests may still fail. Request bodies and HTTP details are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM security solution deletion (`Microsoft.Security/locations/securitySolutions/delete`; also monitor deprecated `Microsoft.Security/securitySolutions/delete`). |
| `caller` | Principal deleting the security solution resource; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path naming the deleted security solution, `locations/{ascLocation}` scope, and resource group. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `subscriptionId` | Affected Azure subscription; inspect `tenantId` for Entra tenant context. |
| `correlationId` | Correlates solution deletion with companion Defender plan downgrades or alert suppression rules. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Recover the solution resource definition, provider/version, ownership, and linked components.
3. Verify final deletion, check companion [Defender pricing writes](/events/azure-microsoft-security-pricings-write/) or [alert suppression rules](/events/azure-microsoft-security-alertssuppressionrules-write/), and consult the actual integration’s documentation for lifecycle effects.
4. Compare vendor-side protection and alert delivery before/after the change; preserve independently stored findings.

### Sample Event

**Synthetic scenario.** The sample illustrates the active location-scoped `Microsoft.Security/locations/securitySolutions/delete` record (`locations/eastus/securitySolutions/niffler-edr-integration`; hunt alongside the deprecated `Microsoft.Security/securitySolutions/delete` operation). `niffler-edr-integration` is fictional and does not establish a specific vendor integration or alert-stream effect.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Security/locations/securitySolutions/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Security/locations/eastus/securitySolutions/niffler-edr-integration"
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
    "uti": "secSolDel216ExampleUti",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100101101",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100101110",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:34:11.7218104Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100101111",
  "operationName": {
    "value": "Microsoft.Security/locations/securitySolutions/delete",
    "localizedValue": "Delete Security Solution"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Security",
    "localizedValue": "Microsoft.Security"
  },
  "resourceType": {
    "value": "Microsoft.Security/locations/securitySolutions",
    "localizedValue": "Microsoft.Security/locations/securitySolutions"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Security/locations/eastus/securitySolutions/niffler-edr-integration",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T17:34:12.2702118Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Security/locations/eastus/securitySolutions/niffler-edr-integration",
    "message": "Microsoft.Security/locations/securitySolutions/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure RBAC resource provider operations: Microsoft.Security](https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/security)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
