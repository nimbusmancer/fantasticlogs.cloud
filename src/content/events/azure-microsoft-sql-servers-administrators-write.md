---
title: Microsoft.Sql/servers/administrators/write
description: "Assigns or replaces the Microsoft Entra ID Administrator on an Azure SQL logical server, granting full data-plane database control."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1098.003
csp: Azure
service: Azure - Azure SQL
tags: ["Azure", "Azure SQL"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Azure SQL Entra auth & SQL database logging docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log request-body omission for SQL administrators/write awaits lab capture."
---

### Event

Sets or overwrites the Microsoft Entra ID Administrator (`administrators/ActiveDirectory`) on an Azure SQL logical server (`Microsoft.Sql/servers/administrators/write`). The designated Entra user, security group, or service principal automatically receives `db_owner` / server-level administrative authority over every database hosted on that SQL logical server—bypassing local SQL authentication passwords entirely.

### Security Context

Replacing the Azure SQL Entra Administrator is a clean control-plane-to-data-plane privilege-escalation and persistence pivot (`T1098.003`). An attacker with `Owner`, `Contributor`, or `SQL Server Contributor` (or a custom role with `Microsoft.Sql/servers/administrators/write`; note that `SQL Security Manager` can read administrators and toggle Entra-only authentication but cannot set or replace the Entra administrator) can promote their own compromised Entra account (or a rogue group/service principal) to SQL Server Entra Administrator, open a firewall rule (`Microsoft.Sql/servers/firewallRules/write`), and immediately authenticate over Entra OAuth to query, export, or tamper with every database on the server. Because production SQL Entra Administrators are typically configured once (bound to a PIM-protected DBA group) and rarely replaced, any unscheduled write is a high-fidelity alert.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Sql/servers/administrators/write`. Because `AzureActivity` typically omits the new administrator's SID and UPN from default properties, inspect the live SQL Entra admin (`az sql server ad-admin list`) or Azure Resource Graph `ResourceChanges`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Replaces the Azure SQL logical server's Entra ID Administrator (`Microsoft.Sql/servers/administrators/write`). |
| `caller` | Principal modifying SQL admin authority; verify against approved DBA IaC roles. |
| `resourceId` | Full ARM path naming the targeted Azure SQL logical server (`.../administrators/ActiveDirectory`). |
| `claims.ipaddr` | Source IP issuing the change; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates Entra admin takeover with immediately following firewall-rule additions or database exports. |

### What to Investigate

1. Run `az sql server ad-admin list` (or query Resource Graph `ResourceChanges`) to identify the new Entra `login` and `sid`—alert immediately if a corporate DBA security group was replaced by an individual user or unfamiliar service principal.
2. Check for companion SQL attacks by the same caller: [SQL firewall rule writes](/events/azure-microsoft-sql-servers-firewallrules-write/), [SQL database exports](/events/azure-microsoft-sql-servers-databases-export-action/), or [SQL database deletions](/events/azure-microsoft-sql-servers-databases-delete/).
3. If opt-in Azure SQL Auditing (disabled by default) is configured to send to Log Analytics for Azure SQL Database, query `AzureDiagnostics | where Category == "SQLSecurityAuditEvents"` (note that a standalone `SQLSecurityAuditEvents` table is for Azure Synapse workspaces, not Azure SQL Database) alongside Entra sign-in logs for `Azure SQL Database` (`022907d3-0f1b-48f7-badc-1ba6abab6d66`) to inspect queries executed under the new administrator.
4. Restore the approved DBA security group as SQL Entra Administrator and review `Owner`, `Contributor`, and `SQL Server Contributor` RBAC assignments.

### Sample Event

**Synthetic scenario.** Draco overwrites the `ActiveDirectory` administrator on `sql-bowtruckle-prod` via Azure CLI right before opening a firewall rule. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.Sql/servers/administrators/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.Sql/servers/sql-bowtruckle-prod/administrators/ActiveDirectory"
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
    "uti": "sqlAdm008ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000071",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000072",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:11:02.6152940Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000073",
  "operationName": {
    "value": "Microsoft.Sql/servers/administrators/write",
    "localizedValue": "Create or Update Server Azure AD Administrator"
  },
  "resourceGroupName": "rg-bowtruckle-data",
  "resourceProviderName": {
    "value": "Microsoft.Sql",
    "localizedValue": "Microsoft.Sql"
  },
  "resourceType": {
    "value": "Microsoft.Sql/servers/administrators",
    "localizedValue": "Microsoft.Sql/servers/administrators"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.Sql/servers/sql-bowtruckle-prod/administrators/ActiveDirectory",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:11:03.2219044Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.Sql/servers/sql-bowtruckle-prod/administrators/ActiveDirectory",
    "message": "Microsoft.Sql/servers/administrators/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure SQL REST API: Server Azure AD Administrators - Create Or Update](https://learn.microsoft.com/en-us/rest/api/sql/server-azure-ad-administrators/create-or-update)
- [Configure and manage Microsoft Entra authentication with Azure SQL](https://learn.microsoft.com/en-us/azure/azure-sql/database/authentication-aad-configure)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
