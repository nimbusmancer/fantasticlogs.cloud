---
title: Microsoft.DocumentDB/databaseAccounts/listKeys/action
description: "Retrieves primary and secondary read-write master keys for an Azure Cosmos DB account."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - Cosmos DB
tags: ["Azure", "Cosmos DB"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Cosmos DB REST API & CDBDataPlaneRequests table schema; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for Cosmos DB listKeys/action awaits lab capture."
---

### Event

Invokes the ARM `listKeys` action (`Microsoft.DocumentDB/databaseAccounts/listKeys/action`) to retrieve the primary and secondary read-write master keys (plus read-only keys) for an Azure Cosmos DB account. Companion `Microsoft.DocumentDB/databaseAccounts/listConnectionStrings/action` and `readonlykeys/action` similarly expose static data-plane credentials. Unless `disableLocalAuth: true` is enforced on the Cosmos DB account, these master keys grant unrestricted data-plane read/write/delete access across every database and container—persisting even if the caller's Entra identity is later revoked.

### Security Context

Harvesting Cosmos DB master keys is a high-impact cloud credential-access action (`T1552`), directly paralleling Storage `listKeys`, Service Bus `listKeys`, and App Configuration `listKeys`. Attackers holding `DocumentDB Account Contributor`, `Contributor`, or `Owner` call `listKeys/action` once to obtain reusable keys that bypass Entra RBAC data-plane controls entirely. Terraform/Bicep deployments and Portal Keys-blade views also trigger `listKeys/action`, so baseline IaC principals and alert on interactive CLI/SDK key sweeps or non-approved callers.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.DocumentDB/databaseAccounts/listKeys/action` (monitor alongside `listConnectionStrings/action` and `readonlykeys/action`). Returned key material is never written to Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Cosmos DB master key retrieval (`Microsoft.DocumentDB/databaseAccounts/listKeys/action`). |
| `caller` | Principal retrieving the database master keys; verify against authorized IaC/DBA roles. |
| `resourceId` | Full ARM path naming the targeted Azure Cosmos DB account and resource group. |
| `claims.ipaddr` | Source IP issuing the key retrieval; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `correlationId` | Correlates master-key harvesting with parallel Storage/Key Vault key sweeps or Cosmos DB firewall edits. |

### What to Investigate

1. Confirm whether `disableLocalAuth` is `false` on the targeted Cosmos DB account (if `true`, local master keys cannot authenticate against the data plane—verify `Microsoft.DocumentDB/databaseAccounts/write` wasn't called to flip `disableLocalAuth` back to `false`!).
2. Check for companion `listConnectionStrings/action`, `readonlykeys/action`, and cross-service credential harvesting ([Storage listKeys](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), [App Configuration listKeys](/events/azure-microsoft-appconfiguration-configurationstores-listkeys-action/), [Service Bus listKeys](/events/azure-microsoft-servicebus-namespaces-authorizationrules-listkeys-action/)).
3. If opt-in Cosmos DB `DataPlaneRequests` diagnostic logging is enabled via Diagnostic Settings, pivot into `CDBDataPlaneRequests` (resource-specific table) or `AzureDiagnostics | where Category == "DataPlaneRequests"` (legacy) using `KeyType` (`keyType_s` in `AzureDiagnostics`, for Direct-mode Primary/Secondary keys) and `AuthTokenType` (`authTokenType_s`, for Gateway/REST key auth)—paired with empty `AadPrincipalId` to separate local key usage from Entra ID RBAC—correlated with `ClientIpAddress` and `OperationName` for bulk `Query` / `Read` exfiltration.
4. Rotate Cosmos DB primary and secondary keys (`regenerateKey/action`) and migrate workloads to Entra RBAC with `disableLocalAuth: true`.

### Sample Event

**Synthetic scenario.** Draco retrieves the read-write master keys for Cosmos DB account `cosmos-bowtruckle-prod` via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.DocumentDB/databaseAccounts/listKeys/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-bowtruckle-prod"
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
    "uti": "cosKey009ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000081",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000082",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:41:18.3019244Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000083",
  "operationName": {
    "value": "Microsoft.DocumentDB/databaseAccounts/listKeys/action",
    "localizedValue": "List Database Account Keys"
  },
  "resourceGroupName": "rg-bowtruckle-data",
  "resourceProviderName": {
    "value": "Microsoft.DocumentDB",
    "localizedValue": "Microsoft.DocumentDB"
  },
  "resourceType": {
    "value": "Microsoft.DocumentDB/databaseAccounts",
    "localizedValue": "Microsoft.DocumentDB/databaseAccounts"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-bowtruckle-prod",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:41:19.0124819Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.DocumentDB/databaseAccounts/cosmos-bowtruckle-prod/listKeys",
    "message": "Microsoft.DocumentDB/databaseAccounts/listKeys/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Cosmos DB REST API: Database Accounts - List Keys](https://learn.microsoft.com/en-us/rest/api/cosmos-db-resource-provider/database-accounts/list-keys)
- [Disable local (key-based) authentication in Azure Cosmos DB](https://learn.microsoft.com/en-us/azure/cosmos-db/how-to-setup-rbac#disable-local-auth)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
