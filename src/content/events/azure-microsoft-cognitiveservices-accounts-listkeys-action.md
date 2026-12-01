---
title: Microsoft.CognitiveServices/accounts/listKeys/action
description: "Retrieves static API keys for an Azure OpenAI Service, Azure AI Foundry, or Azure AI Services account."
tactics:
  - credential-access
techniques:
  - T1552
csp: Azure
service: Azure - AI Services
tags: ["Azure", "Azure OpenAI", "AI Security", "LLMjacking"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for CognitiveServices listKeys/action awaits lab capture."
---

### Event

Invokes the ARM `listKeys` action (`Microsoft.CognitiveServices/accounts/listKeys/action`) to retrieve static `key1` and `key2` API keys for an Azure OpenAI Service, Azure AI Foundry hub/services account, or Azure AI Services resource. Unless `disableLocalAuth: true` is enforced on the AI resource, these long-lived keys allow unauthenticated-by-Entra HTTPS calls to invoke frontier LLM endpoints (such as GPT-4o/o-series), query fine-tuned models, or access Assistants/Files stores from anywhere permitted by the resource's network firewall (creating new model deployments via `deployments/write` requires ARM/Entra RBAC rather than static data-plane API keys).

### Security Context

Harvesting Azure OpenAI / AI Services API keys is a high-value cloud credential-access action (`T1552`, matching all sibling Azure `*listKeys/action` events) that frequently precedes Azure **LLMjacking**. Attackers with `Cognitive Services Contributor`, `Contributor`, or `Owner` harvest static API keys to resell high-quota GPT/frontier-model inference externally (running up massive token billing spikes), exfiltrate uploaded Assistants/fine-tuning datasets, or interact with enterprise RAG endpoints while bypassing Entra ID Conditional Access and sign-in monitoring entirely. IaC deployments and Azure AI Foundry Studio views also invoke `listKeys/action`, so baseline approved principals and disable local key auth (`disableLocalAuth: true`) in favor of Entra RBAC.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.CognitiveServices/accounts/listKeys/action` (also monitor `deployments/write` for new high-TPM model deployments and `accounts/write` flipping `disableLocalAuth: false`). Returned API keys are never written to Activity Logs.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Retrieves Azure OpenAI / AI Services static API keys (`Microsoft.CognitiveServices/accounts/listKeys/action`). |
| `caller` | Principal harvesting AI API keys; distinguish Terraform/Bicep pipelines from unexpected interactive users. |
| `resourceId` | Full ARM path naming the targeted Azure OpenAI / AI Services account and resource group. |
| `claims.ipaddr` | Source IP retrieving the keys; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `correlationId` | Correlates key theft with new model deployments (`deployments/write`), firewall opening (`accounts/write`), or Azure ML GPU launches. |

### What to Investigate

1. Check whether `disableLocalAuth` is `false` on the targeted AI resource and whether `publicNetworkAccess` is `Enabled` without IP restrictions.
2. Inspect Azure Monitor metrics (`ProcessedPromptTokens`, `GeneratedTokens`, `AzureOpenAIRequests`) and `AzureDiagnostics` (`Category == "RequestResponse"`) on the AI resource for sudden inference spikes or external caller IPs after `eventTimestamp`.
3. Check for companion `Microsoft.CognitiveServices/accounts/deployments/write` (deploying expensive high-TPM models) and cross-service key sweeps ([Storage listKeys](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), [Cosmos DB listKeys](/events/azure-microsoft-documentdb-databaseaccounts-listkeys-action/)).
4. Regenerate both keys (`regenerateKey/action`) immediately and enforce `disableLocalAuth: true` via Azure Policy so workloads authenticate exclusively with Entra Managed Identities.

### Sample Event

**Synthetic scenario.** Draco retrieves the static API keys for Azure OpenAI account `oai-occamy-prod` via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.CognitiveServices/accounts/listKeys/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-ai/providers/Microsoft.CognitiveServices/accounts/oai-occamy-prod"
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
    "uti": "oaiKey014ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000131",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000132",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:58:14.2219044Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000133",
  "operationName": {
    "value": "Microsoft.CognitiveServices/accounts/listKeys/action",
    "localizedValue": "List Keys"
  },
  "resourceGroupName": "rg-occamy-ai",
  "resourceProviderName": {
    "value": "Microsoft.CognitiveServices",
    "localizedValue": "Microsoft.CognitiveServices"
  },
  "resourceType": {
    "value": "Microsoft.CognitiveServices/accounts",
    "localizedValue": "Microsoft.CognitiveServices/accounts"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-ai/providers/Microsoft.CognitiveServices/accounts/oai-occamy-prod",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:58:14.9182041Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-ai/providers/Microsoft.CognitiveServices/accounts/oai-occamy-prod/listKeys",
    "message": "Microsoft.CognitiveServices/accounts/listKeys/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure AI Services REST API: Accounts - List Keys](https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/accounts/list-keys)
- [Disable local authentication in Azure AI services](https://learn.microsoft.com/en-us/azure/ai-services/disable-local-auth)
- [MITRE ATT&CK T1552](https://attack.mitre.org/techniques/T1552/)
