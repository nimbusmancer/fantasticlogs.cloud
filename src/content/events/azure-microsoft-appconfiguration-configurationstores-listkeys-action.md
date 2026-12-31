---
title: Microsoft.AppConfiguration/configurationStores/listKeys/action
description: "Retrieves access keys for an Azure App Configuration store."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - App Configuration
tags: ["Azure", "App Configuration"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log operationName casing and claims serialization await lab capture."
---

### Event

Returns store access keys and connection strings, including read-only and read-write keys. Primary and secondary keys exist for each access level; this is not simply one key of each kind. Effective data access also depends on access-key authentication being enabled and network reachability.

### Security Context

Unauthorized key retrieval can expose credentials (`T1552`). Deployment tooling and key administration also use it. Keys are separate from the caller’s password, but can be rotated and access-key authentication disabled. Key Vault references are references, not proof that underlying Key Vault secrets were retrieved.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.AppConfiguration/configurationStores/ListKeys/action` (use case-insensitive matching such as KQL `=~` because RBAC definitions use `listKeys/action` while Activity Log records may emit `ListKeys/action`). This is a synchronous `POST /listKeys` (`200 OK`) operation—verify `status.value` (`Succeeded` vs. `Failed`) and `subStatus.value` (`OK`). Request and response bodies are optional and export-dependent, and secret key values are never written into Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM key-listing operation (`Microsoft.AppConfiguration/configurationStores/ListKeys/action`). |
| `caller` | Principal retrieving the access keys; inspect `claims.appid` and `claims.ipaddr` for client context. |
| `resourceId` | Full ARM path of the targeted App Configuration store. |
| `status.value` | Recorded outcome (`Succeeded`, `Started`, `Failed`) paired with `subStatus.value` (`OK`); returned key values are not logged. |
| `httpRequest.clientIpAddress` | Client IP address issuing the ARM `POST /listKeys` request. |
| `correlationId` | Correlates `Started`/`Succeeded` Activity Log records with parallel key-harvesting bursts. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify why this identity needed shared access keys rather than Entra RBAC data-plane access.
3. Check local key authentication (`disableLocalAuth`), network controls, and which keys could have been returned; never copy live connection strings into notes.
4. Correlate store data-plane activity, [Key Vault secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/), parallel [storage key listings](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), and key rotation. Do not infer arbitrary downstream secrets from a store name.

### Sample Event

**Synthetic scenario.** The sample records a successful key-list action without key material or evidence of subsequent data access.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.AppConfiguration/configurationStores/ListKeys/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.AppConfiguration/configurationStores/appconf-occamy-prod"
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
  "correlationId": "90000000-0000-4000-8000-000001110100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000001110101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:58:32.6172843Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000001110110",
  "operationName": {
    "value": "Microsoft.AppConfiguration/configurationStores/ListKeys/action",
    "localizedValue": "List App Configuration store keys"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.AppConfiguration",
    "localizedValue": "Microsoft App Configuration"
  },
  "resourceType": {
    "value": "Microsoft.AppConfiguration/configurationStores",
    "localizedValue": "Microsoft.AppConfiguration/configurationStores"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.AppConfiguration/configurationStores/appconf-occamy-prod",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:58:33.0184215Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.AppConfiguration/configurationStores/appconf-occamy-prod",
    "message": "Microsoft.AppConfiguration/configurationStores/ListKeys/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000001110111",
    "clientIpAddress": "203.0.113.66",
    "method": "POST",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.AppConfiguration/configurationStores/appconf-occamy-prod/listKeys?api-version=2023-03-01"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: App Configuration Stores - List Keys](https://learn.microsoft.com/en-us/rest/api/appconfiguration/configuration-stores/list-keys?view=rest-appconfiguration-2024-06-01)
- [Azure App Configuration: Authorize access with Microsoft Entra ID](https://learn.microsoft.com/en-us/azure/azure-app-configuration/concept-enable-rbac)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
