---
title: Microsoft.HybridCompute/machines/extensions/delete
description: "Requests removal of an extension from an Azure Arc-enabled server."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: Azure
service: Azure - Azure Arc
tags: ["Azure", "Azure Arc"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log schema & Azure Arc extension docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log asynchronous completion progression and claims serialization await lab capture."
---

### Event

Removes the specified Arc extension resource through its handler lifecycle. The effect on installed software depends on the extension and host state. An `MDE.Linux` resource name is not enough to prove sensor uninstall, offboarding, or lost telemetry.

### Security Context

Unauthorized removal of a security extension (such as Defender for Endpoint or Azure Monitor Agent) on a hybrid Arc-enrolled server can impair defenses (contextual `T1685`). Agent repair and planned retirement also use this operation. HTTP `202` acceptance does not establish completed removal or the endpoint’s protection state.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.HybridCompute/machines/extensions/delete`. Inspect `status`/`subStatus` and related records; asynchronous acceptance (`202 Accepted`) is not final resource-state evidence. Request bodies are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Azure Arc machine extension deletion (`Microsoft.HybridCompute/machines/extensions/delete`). |
| `caller` | Principal requesting extension removal; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the Arc-enabled server and targeted extension resource (`MDE.Linux`). |
| `status.value` | Outcome paired with `subStatus.value` (`Accepted` HTTP 202 vs. final completion). |
| `httpRequest.clientIpAddress` | Client IP issuing the ARM `DELETE` request. |
| `correlationId` | Correlates asynchronous `Started`, `Accepted`, and completion (`Succeeded`/`Failed`) Activity Log records for this extension deletion request. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Recover extension publisher, type, version, and configuration and compare with approved maintenance.
3. Follow removal to completion and inspect handler logs, host services, Defender onboarding/protection state, and companion [Defender auto-provisioning changes](/events/azure-microsoft-security-autoprovisioningsettings-write/).
4. Check actual telemetry continuity and any policy-driven reinstallation; distinguish offboarding from uninstall.

### Sample Event

**Synthetic scenario.** The sample records an accepted deletion request for an extension named MDE.Linux. No host-side result or telemetry gap is shown.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.HybridCompute/machines/extensions/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.HybridCompute/machines/arc-onprem-pipeline-01/extensions/MDE.Linux"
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
  "correlationId": "90000000-0000-4000-8000-000011010100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000011010101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T23:18:08.7172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000011010110",
  "operationName": {
    "value": "Microsoft.HybridCompute/machines/extensions/delete",
    "localizedValue": "Delete Machine Extension"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.HybridCompute",
    "localizedValue": "Microsoft.HybridCompute"
  },
  "resourceType": {
    "value": "Microsoft.HybridCompute/machines/extensions",
    "localizedValue": "Microsoft.HybridCompute/machines/extensions"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.HybridCompute/machines/arc-onprem-pipeline-01/extensions/MDE.Linux",
  "status": {
    "value": "Accepted",
    "localizedValue": "Accepted"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T23:18:09.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.HybridCompute/machines/arc-onprem-pipeline-01/extensions/MDE.Linux",
    "message": "Microsoft.HybridCompute/machines/extensions/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000011010111",
    "clientIpAddress": "203.0.113.66",
    "method": "DELETE",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.HybridCompute/machines/arc-onprem-pipeline-01/extensions/MDE.Linux?api-version=2024-07-10"
  },
  "identity": null
}
```

### Sources

- [Azure Arc-enabled servers: Manage VM extensions](https://learn.microsoft.com/en-us/azure/azure-arc/servers/manage-vm-extensions)
- [Microsoft Defender for Endpoint: Offboard Linux devices](https://learn.microsoft.com/en-us/defender-endpoint/linux-off-board-endpoints)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
