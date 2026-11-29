---
title: Microsoft.Sql/servers/databases/export/action
description: "Requests export of Azure SQL Database schema and data to a BACPAC in Blob Storage."
tactics:
  - collection
  - exfiltration
techniques:
  - T1213.006
  - T1537
csp: Azure
service: Azure - Azure SQL
tags: ["Azure", "Azure SQL"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody inclusion/redaction and asynchronous completion records await lab capture."
---

### Event

Initiates an asynchronous export. A BACPAC contains database schema and data; it is not a transactional backup or transaction-log archive. Valid database/storage authorization and service connectivity are required. For transactional consistency, Microsoft recommends no writes during export or exporting a transactionally consistent database copy.

### Security Context

Unauthorized export can collect database contents (`T1213.006`). Transfer to an adversary-controlled cloud storage account can additionally support exfiltration (`T1537`), though destination ownership and completed transfer must be established. HTTP `202` proves acceptance, not a completed artifact or download.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Sql/servers/databases/export/action`. Correlate `status`, `subStatus`, and final resource state; accepted asynchronous requests (`202 Accepted`) may still fail. Request bodies and HTTP details are optional and export-dependent, and sensitive credentials (`storageKey`, `administratorLoginPassword`) should never be expected in cleartext.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM SQL database BACPAC export (`Microsoft.Sql/servers/databases/export/action`). |
| `caller` | Principal initiating the export; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the source SQL server and exported database. |
| `properties.requestbody` | Captures destination `storageUri`, `storageKeyType`, `authenticationType`, and `administratorLogin` when exported (secret fields redacted/omitted). |
| `status.value` | Asynchronous acceptance (`Accepted` HTTP 202) versus final completion record. |
| `correlationId` | Correlates asynchronous export completion with destination storage writes or subsequent database deletion. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify export approval, database access, storage authorization type, destination `storageUri` account ownership, and network configuration.
3. Follow the export operation to completion and confirm the resulting BACPAC blob and data scope without exposing secrets; check for subsequent [database deletion](/events/azure-microsoft-sql-servers-databases-delete/).
4. Correlate destination `StorageBlobLogs` (including [CopyBlob](/events/azure-copyblob/) or blob downloads) and actual transfer; distinguish portable export from complete backup/recovery coverage.

### Sample Event

**Synthetic scenario.** The request illustrates a SAS-authorized BACPAC destination with credentials replaced by placeholders. It is not executable as written. The hostname does not prove attacker ownership; the accepted response does not prove export completion.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Sql/servers/databases/export/action",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Sql/servers/sql-occamy-prod-server/databases/sqldb-occamy-events"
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
    "uti": "sqlExp221ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100010000",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100010001",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:46:11.7218012Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100110101",
  "operationName": {
    "value": "Microsoft.Sql/servers/databases/export/action",
    "localizedValue": "Export SQL Database"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Sql",
    "localizedValue": "Microsoft.Sql"
  },
  "resourceType": {
    "value": "Microsoft.Sql/servers/databases",
    "localizedValue": "Microsoft.Sql/servers/databases"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Sql/servers/sql-occamy-prod-server/databases/sqldb-occamy-events",
  "status": {
    "value": "Accepted",
    "localizedValue": "Accepted"
  },
  "subStatus": {
    "value": "Accepted",
    "localizedValue": "Accepted (HTTP Status Code: 202)"
  },
  "submissionTimestamp": "2026-04-15T18:46:12.2402185Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Accepted",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Sql/servers/sql-occamy-prod-server/databases/sqldb-occamy-events/export",
    "message": "Microsoft.Sql/servers/databases/export/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"storageKeyType\":\"SharedAccessKey\",\"storageKey\":\"<REDACTED-SAS-TOKEN>\",\"storageUri\":\"https://flcdracoexfil666.blob.core.windows.net/exfil/sqldb-occamy-events.bacpac\",\"administratorLogin\":\"flcadmin\",\"administratorLoginPassword\":\"<REDACTED-PASSWORD>\",\"authenticationType\":\"SQL\"}"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure REST API: SQL Databases - Export](https://learn.microsoft.com/en-us/rest/api/sql/databases/export?view=rest-sql-2023-08-01)
- [Azure SQL Database: Export to a BACPAC file](https://learn.microsoft.com/en-us/azure/azure-sql/database/database-export?view=azuresql)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1213.006](https://attack.mitre.org/techniques/T1213/006/)
- [MITRE ATT&CK T1537](https://attack.mitre.org/techniques/T1537/)
