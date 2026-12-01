---
title: Microsoft.DataFactory/factories/pipelines/createRun/action
description: "Triggers an Azure Data Factory pipeline run, capable of pivoting into on-premises networks via Self-Hosted Integration Runtimes (SHIR) or extracting linked-service credentials."
tactics:
  - execution
  - lateral-movement
techniques:
  - T1072
  - T1648
csp: Azure
service: Azure - Data Factory
tags: ["Azure", "Data Factory", "Hybrid"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for Data Factory createRun/action and linkedservices/write awaits lab capture."
---

### Event

Manually triggers execution of an Azure Data Factory pipeline (`Microsoft.DataFactory/factories/pipelines/createRun/action`). Pipelines orchestrate serverless data-movement, SQL query, Web/HTTP webhook, and Custom Batch activities—and crucially can route commands and database connections through **Self-Hosted Integration Runtimes (SHIR)** installed on corporate on-premises servers inside private internal networks. (Azure Synapse Analytics pipelines instead execute on the Synapse data plane and emit `SynapseIntegrationPipelineRuns` diagnostic logs rather than this ARM Activity Log action.)

### Security Context

Abusing Azure Data Factory pipelines and SHIR nodes is a stealthy serverless execution (`T1648`) and **cloud-to-on-premises lateral movement** (`T1072`) path, frequently overlooked compared to VMs or Azure Arc. An attacker with `Data Factory Contributor` or `Contributor` can create or edit a pipeline (`pipelines/write`) and linked service (`linkedservices/write`) pointing an internal SHIR at an attacker-controlled HTTP/ODBC/SQL server—or invoke `createRun/action` on a modified pipeline—to run queries against on-premises SQL/Oracle databases, capture stored linked-service credentials via a rogue endpoint, or copy internal file shares straight into external storage. Scheduled data-engineering jobs run constantly, so prioritize ad-hoc manual `createRun/action` calls immediately following `pipelines/write` or `linkedservices/write` by unexpected interactive users.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.DataFactory/factories/pipelines/createRun/action` (correlate closely with `Microsoft.DataFactory/factories/pipelines/write`, `linkedservices/write`, and `integrationRuntimes/listAuthKeys/action`). Enable Data Factory Diagnostic Settings (`ADFPipelineRun`, `ADFActivityRun`) for runtime activity outputs and error details.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Triggers a Data Factory pipeline run (`Microsoft.DataFactory/factories/pipelines/createRun/action`). |
| `caller` | Principal triggering the ad-hoc run; distinguish scheduled ETL service principals from interactive users. |
| `resourceId` | Full ARM path naming the Data Factory instance and executed pipeline name. |
| `claims.ipaddr` | Source IP issuing the trigger; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `correlationId` | Correlates `createRun/action` with immediately preceding `pipelines/write`, `linkedservices/write`, or SHIR auth-key listings. |

### What to Investigate

1. Check `AzureActivity` right before `createRun/action` for `Microsoft.DataFactory/factories/pipelines/write`, `linkedservices/write`, or `integrationRuntimes/listAuthKeys/action` by the same caller.
2. Inspect the pipeline JSON definition (`az datafactory pipeline show`) for Web/Webhook activities sending secrets to external URLs, Copy activities targeting external storage accounts, or activities routed through an on-premises Self-Hosted Integration Runtime (SHIR).
3. Review `ADFPipelineRun` and `ADFActivityRun` diagnostic logs plus EDR/network logs on the corporate SHIR server (`diahost.exe` / `diawp.exe` outbound connections and child processes).
4. Audit the Data Factory's Managed Identity permissions and rotate any on-premises SQL/file-share credentials referenced in modified linked services.

### Sample Event

**Synthetic scenario.** Draco manually triggers pipeline `pipe-onprem-sql-sync` inside Data Factory `adf-occamy-etl` via Azure CLI right after modifying its linked service. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.DataFactory/factories/pipelines/createRun/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.DataFactory/factories/adf-occamy-etl/pipelines/pipe-onprem-sql-sync"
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
    "uti": "adfRun016ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000151",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000152",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T20:05:19.1048291Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000153",
  "operationName": {
    "value": "Microsoft.DataFactory/factories/pipelines/createRun/action",
    "localizedValue": "Create Pipeline Run"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.DataFactory",
    "localizedValue": "Microsoft.DataFactory"
  },
  "resourceType": {
    "value": "Microsoft.DataFactory/factories/pipelines",
    "localizedValue": "Microsoft.DataFactory/factories/pipelines"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.DataFactory/factories/adf-occamy-etl/pipelines/pipe-onprem-sql-sync",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T20:05:19.8190422Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.DataFactory/factories/adf-occamy-etl/pipelines/pipe-onprem-sql-sync/createRun",
    "message": "Microsoft.DataFactory/factories/pipelines/createRun/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Data Factory REST API: Pipelines - Create Run](https://learn.microsoft.com/en-us/rest/api/datafactory/pipelines/create-run)
- [Monitor Azure Data Factory with Azure Monitor](https://learn.microsoft.com/en-us/azure/data-factory/monitor-using-azure-monitor)
- [MITRE ATT&CK T1072](https://attack.mitre.org/techniques/T1072/)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
