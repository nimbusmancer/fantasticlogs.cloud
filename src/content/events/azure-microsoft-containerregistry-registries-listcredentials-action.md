---
title: Microsoft.ContainerRegistry/registries/listCredentials/action
description: "Retrieves the shared admin credentials of an Azure Container Registry."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - Container Registry
tags: ["Azure", "Container Registry"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

The registry admin account must be enabled (`adminUserEnabled: true`). Its username and two independently renewable passwords provide shared registry push/pull access. ARM permission to retrieve credentials and subsequent registry authentication are separate; network restrictions still apply.

### Security Context

Unauthorized credential retrieval can expose shared registry credentials (`T1552`). Approved provisioning also uses this operation. A successful request does not prove image download, modification, or deployment to an AKS workload.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.ContainerRegistry/registries/listCredentials/action`. This is a synchronous `POST /listCredentials` (`200 OK`) operation—verify `status.value` (`Succeeded` vs. `Failed`) and `subStatus.value` (`OK`). Request/response bodies are optional and export-dependent, and returned passwords are never written to Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Container Registry credential listing (`Microsoft.ContainerRegistry/registries/listCredentials/action`). |
| `caller` | Principal retrieving the shared registry admin passwords; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Full ARM path naming the targeted Azure Container Registry and resource group. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`); passwords are never logged. |
| `httpRequest.clientIpAddress` | Client IP issuing the ARM `POST /listCredentials` request. |
| `correlationId` | Correlates `Started`/`Succeeded` Activity Log records with parallel AKS or storage key retrieval bursts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Check `adminUserEnabled`, caller authorization, and the approved need for shared admin credentials instead of Entra RBAC or scoped tokens.
3. Inspect registry network restrictions and password rotation history; handle any returned passwords as secrets.
4. Correlate actual ACR diagnostic logs (`ContainerRegistryLoginEvents`, `ContainerRegistryRepositoryEvents`) and [AKS cluster activity](/events/azure-microsoft-containerservice-managedclusters-runcommand-action/) before claiming workload compromise.

### Sample Event

**Synthetic scenario.** The sample records successful credential retrieval. Returned passwords and downstream registry activity are absent.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.ContainerRegistry/registries/listCredentials/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerRegistry/registries/acroccamy"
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
  "correlationId": "90000000-0000-4000-8000-000010111000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000010111001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T22:42:18.7172938Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000010111010",
  "operationName": {
    "value": "Microsoft.ContainerRegistry/registries/listCredentials/action",
    "localizedValue": "List Container Registry credentials"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.ContainerRegistry",
    "localizedValue": "Microsoft Container Registry"
  },
  "resourceType": {
    "value": "Microsoft.ContainerRegistry/registries",
    "localizedValue": "Microsoft.ContainerRegistry/registries"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerRegistry/registries/acroccamy",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T22:42:19.0218732Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerRegistry/registries/acroccamy",
    "message": "Microsoft.ContainerRegistry/registries/listCredentials/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000010111011",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "url": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.ContainerRegistry/registries/acroccamy/listCredentials?api-version=2023-11-01-preview"
  },
  "identity": null
}
```

### Sources

- [Azure Container Registry authentication options](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-authentication)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
