---
title: Microsoft.Sql/servers/firewallRules/write
description: "Creates or modifies an IP-based firewall rule on an Azure SQL logical server, exposing database connectivity over public endpoints."
tactics:
  - defense-impairment
techniques:
  - T1686.001
csp: Azure
service: Azure - Azure SQL
tags: ["Azure", "Azure SQL", "Firewall"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Azure SQL firewall, auditing & T-SQL BACKUP docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log properties serialization for Azure SQL firewallRules/write awaits lab capture."
---

### Event

Adds or modifies a server-level IP firewall rule (`Microsoft.Sql/servers/firewallRules`) on an Azure SQL Database logical server, permitting direct TCP port `1433` connections from the specified IPv4 range (`startIpAddress` to `endIpAddress`). Special rule `AllowAllWindowsAzureIps` (`0.0.0.0`–`0.0.0.0`) permits connections from **any** Azure tenant's services, while `0.0.0.0`–`255.255.255.255` opens the server to the entire public internet.

### Security Context

Opening an Azure SQL server firewall rule is a common cloud firewall modification (`T1686.001`) performed right before direct SQL credential authentication, database dumping, or ransomware tampering. Attackers who discover SQL connection strings in App Service settings or Key Vault—or who assign themselves as the Microsoft Entra SQL administrator—cannot connect from external infrastructure until they add their own IP or a wildcard range (`0.0.0.0`–`255.255.255.255`) to the SQL firewall (and ensure `publicNetworkAccess` is enabled). Developers also frequently add temporary client IPs in non-production environments via Azure Portal or SSMS, so focus alerting on production SQL servers, wide CIDR ranges, `AllowAllWindowsAzureIps`, and unexpected callers.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Sql/servers/firewallRules/write`. Because the Activity Log does not record `startIpAddress` or `endIpAddress`, inspect the live firewall rule via ARM (`az sql server firewall-rule show`) or Azure Resource Graph `ResourceChanges`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Azure SQL server firewall rule addition or edit (`Microsoft.Sql/servers/firewallRules/write`). |
| `caller` | Principal modifying the SQL firewall; verify authorized DBA or IaC deployment identity. |
| `resourceId` | Full ARM path naming the targeted Azure SQL logical server and firewall rule name (watch `AllowAllWindowsAzureIps` or ad-hoc client rules). |
| `claims.ipaddr` | Source IP submitting the firewall write; check whether this IP matches the newly allowlisted address. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` / `OK`). |
| `correlationId` | Correlates firewall opening with preceding `Microsoft.Sql/servers/write` (`publicNetworkAccess: Enabled`) or `administrators/write` edits. |

### What to Investigate

1. Retrieve the created firewall rule (`az sql server firewall-rule show`) to verify `startIpAddress` and `endIpAddress`; treat `0.0.0.0`–`255.255.255.255`, `0.0.0.0`–`0.0.0.0` (`AllowAllWindowsAzureIps`), or unfamiliar external IPs on production servers as high priority.
2. Check `AzureActivity` for companion SQL management actions: `Microsoft.Sql/servers/administrators/write` (setting a new Entra admin), [SQL database exports](/events/azure-microsoft-sql-servers-databases-export-action/), [SQL database deletions](/events/azure-microsoft-sql-servers-databases-delete/), or preceding [Key Vault secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/).
3. If opt-in Azure SQL Auditing (disabled by default) is configured to Log Analytics for Azure SQL Database, query `AzureDiagnostics | where Category == "SQLSecurityAuditEvents"` (not a standalone `SQLSecurityAuditEvents` table, which is for Azure Synapse) immediately after the firewall change for successful logins (`DATABASE AUTHENTICATION SUCCEEDED`), bulk `SELECT` / metadata-enumeration queries (including `SqlPackage` BACPAC extraction traffic), or schema/user changes from the newly allowlisted IP—while monitoring `AzureActivity` for ARM `Microsoft.Sql/servers/databases/export/action` (native T-SQL `BACKUP` is not supported on Azure SQL Database).
4. Remove unauthorized firewall rules, disable public network access in favor of Private Endpoints where possible, and rotate any exposed SQL login passwords.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy creating a new firewall rule (`allow-temp-client-666`) on the `sql-bowtruckle-prod` Azure SQL server via Azure CLI.

Exact field presence, `subStatus` values (`Created` vs. `OK`), and `properties` serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Sql/servers/firewallRules/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.Sql/servers/sql-bowtruckle-prod/firewallRules/allow-temp-client-666"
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
    "uti": "sqlFw029ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000281",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000282",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:12:04.8821044Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000283",
  "operationName": {
    "value": "Microsoft.Sql/servers/firewallRules/write",
    "localizedValue": "Create or Update Firewall Rule"
  },
  "resourceGroupName": "rg-bowtruckle-data",
  "resourceProviderName": {
    "value": "Microsoft.Sql",
    "localizedValue": "Microsoft.Sql"
  },
  "resourceType": {
    "value": "Microsoft.Sql/servers/firewallRules",
    "localizedValue": "Microsoft.Sql/servers/firewallRules"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.Sql/servers/sql-bowtruckle-prod/firewallRules/allow-temp-client-666",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T19:12:05.5129041Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-bowtruckle-data/providers/Microsoft.Sql/servers/sql-bowtruckle-prod/firewallRules/allow-temp-client-666",
    "message": "Microsoft.Sql/servers/firewallRules/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure SQL REST API: Firewall Rules - Create Or Update](https://learn.microsoft.com/en-us/rest/api/sql/firewall-rules/create-or-update)
- [Azure SQL Database: IP firewall rules](https://learn.microsoft.com/en-us/azure/azure-sql/database/firewall-configure)
- [MITRE ATT&CK T1686.001](https://attack.mitre.org/techniques/T1686/001/)
