---
title: Microsoft.Web/sites/config/write
description: "Modifies configuration, application settings, startup commands, or package URLs on an Azure App Service Web App, Function App, or Logic App Standard."
tactics:
  - execution
  - persistence
  - privilege-escalation
techniques:
  - T1648
  - T1546
csp: Azure
service: Azure - Web
tags: ["Azure", "App Service", "Azure Functions"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn App Service SiteConfig & basicPublishingCredentialsPolicies REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log sub-resource path for sites/config/appsettings vs. sites/config/web awaits lab capture."
---

### Event

Creates or updates configuration resources on an Azure App Service Web App, Azure Function App, or Logic App Standard (`Microsoft.Web/sites/config`), including application settings (`appsettings`), connection strings (`connectionstrings`), general site configuration (`web`), startup commands (`appCommandLine`), deployment source (`WEBSITE_RUN_FROM_PACKAGE`), `ftpsState`, and IP access restrictions.

### Security Context

Modifying App Service or Function App configuration is a versatile serverless code execution (`T1648`) and event-triggered persistence/privilege-escalation (`T1546`) primitive, mirroring AWS `UpdateFunctionCode20150331v2` and GCP `FunctionService.UpdateFunction`. An attacker with `Website Contributor` or `Contributor` can point `WEBSITE_RUN_FROM_PACKAGE` to an attacker-hosted ZIP package, inject a malicious `appCommandLine` startup command, relax `ftpsState`, or disable IP restrictions to execute code inside the app's runtime under its attached Managed Identity. To detect direct secret reading, monitor companion `Microsoft.Web/sites/config/list/action` (which returns plaintext `appsettings` and `connectionstrings`) and `Microsoft.Web/sites/publishxml/action` (which returns Kudu/FTP deployment credentials). Routine CI/CD deployments frequently call `sites/config/write`, so differentiate approved pipeline principals from interactive user edits.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Web/sites/config/write`. Note that Activity Logs do not log modified `appsettings` values or secrets; inspect the current App Service configuration, deployment history (Kudu/SCM), and App Service resource logs (`AppServiceConsoleLogs`, `AppServiceAppLogs`, `AppServiceAuditLogs`) to determine exactly what changed. **SCM/FTP Basic Auth coverage note:** toggling SCM/Kudu or FTP Basic Authentication does **not** emit `Microsoft.Web/sites/config/write`—those controls live on separate child resources (`Microsoft.Web/sites/basicPublishingCredentialsPolicies/scm` and `/ftp`, `properties.allow`) and log under `Microsoft.Web/sites/basicPublishingCredentialsPolicies/write`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | App Service / Function App configuration update (`Microsoft.Web/sites/config/write`). |
| `caller` | Principal modifying app configuration; compare against approved CI/CD deployment service principals. |
| `resourceId` | Full ARM path naming the targeted site and config sub-resource (for example, `/config/appsettings` or `/config/web`). |
| `claims.ipaddr` | Source IP issuing the write; pair with `claims.appid` (Azure CLI/Portal vs. GitHub Actions/Azure DevOps). |
| `status.value` | Recorded outcome (`Succeeded` vs. `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates config edits with companion `config/list/action`, `publishxml/action`, or Function host-key listings. |

### What to Investigate

1. Inspect the modified config sub-resource (`appsettings`, `web`, `connectionstrings`, `authsettingsV2`) directly in ARM for suspicious `WEBSITE_RUN_FROM_PACKAGE` URLs, modified `appCommandLine`, weakened `ftpsState`, or relaxed IP access restrictions.
2. Check for companion `Microsoft.Web/sites/config/list/action`, `Microsoft.Web/sites/publishxml/action`, `Microsoft.Web/sites/basicPublishingCredentialsPolicies/write` (`scm` / `ftp` `properties.allow`), and [Function App host key listings](/events/azure-microsoft-web-sites-host-listkeys-action/) by the same caller.
3. Verify whether the target Web App or Function App holds a privileged Managed Identity (or recently received one via [user-assigned identity assignment](/events/azure-microsoft-managedidentity-userassignedidentities-assign-action/)) and pivot to [Managed Identity sign-ins](/events/azure-entra-signinlogs-managedidentity/) for unexpected token requests.
4. Review App Service deployment logs (`deployments`) and `AppServiceHTTPLogs` / `FunctionAppLogs` for newly deployed functions or reverse shells.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy updating `/config/appsettings` on the `func-occamy-billing` Function App via Azure CLI.

Exact field presence, sub-resource path formatting (`/config/appsettings` vs. `/config/web`), and `properties` serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Web/sites/config/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/func-occamy-billing/config/appsettings"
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
    "uti": "webCfg018ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000171",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000172",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:42:19.6012843Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000173",
  "operationName": {
    "value": "Microsoft.Web/sites/config/write",
    "localizedValue": "Update Web App Configuration"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Web",
    "localizedValue": "Microsoft.Web"
  },
  "resourceType": {
    "value": "Microsoft.Web/sites/config",
    "localizedValue": "Microsoft.Web/sites/config"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/func-occamy-billing/config/appsettings",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:42:20.2219044Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/func-occamy-billing/config/appsettings",
    "message": "Microsoft.Web/sites/config/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure App Service REST API: Web Apps - Update Application Settings](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/update-application-settings)
- [Azure App Service REST API: Web Apps - Update Configuration](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/update-configuration)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1546](https://attack.mitre.org/techniques/T1546/)
