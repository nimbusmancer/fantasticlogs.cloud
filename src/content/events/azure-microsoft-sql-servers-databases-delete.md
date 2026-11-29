---
title: Microsoft.Sql/servers/databases/delete
description: "Deletes an Azure SQL Database while recovery depends on retained backups."
tactics:
  - impact
techniques:
  - T1485
csp: Azure
service: Azure - Azure SQL
tags: ["Azure", "Azure SQL"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log claims and properties serialization await lab capture."
---

### Event

Deletes the Azure SQL Database resource. A deleted database can be restored on the surviving logical server within applicable point-in-time restore (PITR) backup retention. Deleting the logical server is a different operation and also removes its PITR backups; separately retained long-term backups require separate review.

### Security Context

Malicious deletion can cause outage or data loss (contextual `T1485`), but it does not automatically establish irreversible destruction. Azure SQL Database’s built-in backup system is not the same as a Recovery Services protected item for SQL Server in a VM.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Sql/servers/databases/delete`. Correlate `status`, `subStatus`, and final resource state; accepted asynchronous requests may still fail. Request bodies and HTTP details are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM Azure SQL Database deletion (`Microsoft.Sql/servers/databases/delete`). |
| `caller` | Principal deleting the database; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path naming the logical SQL server and deleted database. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK`). |
| `subscriptionId` | Affected Azure subscription; inspect `tenantId` for Entra tenant context. |
| `correlationId` | Correlates database deletion with preceding BACPAC exports or lock removals. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Confirm final database state and approved retirement, check for prior [management lock deletions](/events/azure-microsoft-authorization-locks-delete/) or [database exports](/events/azure-microsoft-sql-servers-databases-export-action/), and inspect the logical server’s state.
3. Inventory deleted-database PITR backups, long-term retention (LTR), geo-replicas, and external exports (distinct from [Recovery Services VM backups](/events/azure-microsoft-recoveryservices-vaults-backupprotecteditems-delete/)).
4. Assess workload impact and coordinate supported restoration; do not invent a prior backup-deletion chain without evidence.

### Sample Event

**Synthetic scenario.** The sample deletes sqldb-occamy-events. It shows neither logical-server deletion nor elimination of PITR or long-term recovery options.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Sql/servers/databases/delete",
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
    "uti": "sqlDel220ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000100001110",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100001111",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:50:18.5128814Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100110100",
  "operationName": {
    "value": "Microsoft.Sql/servers/databases/delete",
    "localizedValue": "Delete SQL database"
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
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:50:19.0428128Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Sql/servers/sql-occamy-prod-server/databases/sqldb-occamy-events",
    "message": "Microsoft.Sql/servers/databases/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure SQL Database: Automated backups and restore](https://learn.microsoft.com/en-us/azure/azure-sql/database/recovery-using-backups?view=azuresql)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1485](https://attack.mitre.org/techniques/T1485/)
