---
title: Microsoft.Web/sites/extensions/write
description: "Installs or executes an Azure App Service / Function App site extension or Kudu ZIP/MSDeploy package deployment."
tactics:
  - execution
  - persistence
techniques:
  - T1648
  - T1505.003
csp: Azure
service: Azure - Web
tags: ["Azure", "App Service", "Kudu", "Web Shell"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn App Service MSDeploy & basicPublishingCredentialsPolicies REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log sub-resource path for sites/extensions/MSDeploy vs. Kudu zipdeploy awaits lab capture."
---

### Event

Invokes an ARM deployment extension on an Azure App Service Web App, Function App, or Logic App Standard (`Microsoft.Web/sites/extensions/write`)—most notably Windows `.../extensions/MSDeploy`, `.../extensions/onedeploy`, or `.../extensions/zipdeploy`—to push application binaries, web shells, or background WebJobs into the app's runtime directory (`D:\home\site\wwwroot` on Windows; `/home/site/wwwroot` on Linux for `onedeploy`/`zipdeploy`, since `MSDeploy` is Windows-only). Distinguish three separate App Service deployment/extension surfaces: (1) ARM `Microsoft.Web/sites/extensions/write` (`MSDeploy`, `onedeploy`, `zipdeploy`), (2) ARM `Microsoft.Web/sites/siteextensions/write` (Windows-only NuGet site extensions installed into `D:\home\SiteExtensions`), and (3) direct Kudu SCM data-plane pushes (`https://<app>.scm.azurewebsites.net/api/zipdeploy` or `/api/command`), which do **not** emit ARM Activity Logs.

### Security Context

Deploying a malicious `MSDeploy`/`onedeploy` package or NuGet site extension implants serverless code execution (`T1648`) and persistent cloud web shells (`T1505.003`) inside an internet-reachable App Service or Function App, granting access to the app's `IDENTITY_ENDPOINT` Managed Identity token, Key Vault references, database connection strings, and VNet-integrated internal endpoints. Attackers with `Website Contributor` or `Contributor` can use ARM `sites/extensions/write` even when FTP/SCM basic auth is disabled. Routine CI/CD pipelines also call `sites/extensions/write`, so distinguish approved deployment service principals from interactive callers or unfamiliar `packageUri` sources.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Web/sites/extensions/write` (also monitor `Microsoft.Web/sites/siteextensions/write` and `Microsoft.Web/sites/publishxml/action`). **Critical logging caveats:** App Service diagnostic logs (`AppServiceAuditLogs`, `AppServiceConsoleLogs`, `AppServiceHTTPLogs`, `AppServicePlatformLogs`) are **disabled by default** and must be explicitly enabled via Diagnostic Settings; additionally, direct **Kudu SCM data-plane pushes** (`/api/zipdeploy`, `/api/command`, FTP) **bypass ARM Activity Logs entirely** and are only visible in opt-in App Service diagnostic logs or Kudu deployment history.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM App Service / Function App deployment extension push (`Microsoft.Web/sites/extensions/write`). |
| `caller` | Principal pushing code/extensions into the site; compare against CI/CD deployment service principals. |
| `resourceId` | Full ARM path naming the targeted Web App / Function App and deployment extension (`extensions/MSDeploy`, `extensions/onedeploy`, or `extensions/zipdeploy`). |
| `claims.ipaddr` | Source IP issuing the deployment; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed` / `Accepted`) paired with `subStatus.value`. |
| `correlationId` | Correlates extension deployment with companion `sites/config/write`, `publishxml/action`, or Managed Identity token requests. |

### What to Investigate

1. Inspect the App Service deployment history (`/deployments` in Kudu or `az webapp log deployment list`) and site filesystem (`D:\home\site\wwwroot` and `D:\home\SiteExtensions` on Windows; `/home/site/wwwroot` on Linux) for unexpected web shells, modified startup scripts, or rogue WebJobs.
2. Check for companion App Service events by the same caller: [sites/config/write](/events/azure-microsoft-web-sites-config-write/), [Function host key listings](/events/azure-microsoft-web-sites-host-listkeys-action/), and `Microsoft.Web/sites/publishxml/action`.
3. Pivot into [Managed Identity sign-in logs](/events/azure-entra-signinlogs-managedidentity/) for the site's attached Managed Identity to detect token harvesting right after deployment.
4. Disable FTP and SCM Basic Authentication by setting `properties.allow: false` on the `Microsoft.Web/sites/basicPublishingCredentialsPolicies/scm` and `/ftp` child resources (for example, `az resource update --namespace Microsoft.Web --resource-type basicPublishingCredentialsPolicies --parent sites/<app> --name scm --set properties.allow=false`), restrict SCM IP access, and redeploy clean application artifacts from source control.

### Sample Event

**Synthetic scenario.** Draco deploys an `MSDeploy` extension package onto `app-occamy-portal` via Azure CLI. Exact `properties` serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.Web/sites/extensions/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/app-occamy-portal/extensions/MSDeploy"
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
    "uti": "webExt012ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000111",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000112",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:50:42.4190283Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000113",
  "operationName": {
    "value": "Microsoft.Web/sites/extensions/write",
    "localizedValue": "Create or Update MSDeploy Extension"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Web",
    "localizedValue": "Microsoft.Web"
  },
  "resourceType": {
    "value": "Microsoft.Web/sites/extensions",
    "localizedValue": "Microsoft.Web/sites/extensions"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/app-occamy-portal/extensions/MSDeploy",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T19:50:43.0928144Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Web/sites/app-occamy-portal/extensions/MSDeploy",
    "message": "Microsoft.Web/sites/extensions/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure App Service REST API: Web Apps - Create MSDeploy Operation](https://learn.microsoft.com/en-us/rest/api/appservice/web-apps/create-ms-deploy-operation)
- [Azure App Service: Diagnostics and audit logging](https://learn.microsoft.com/en-us/azure/app-service/troubleshoot-diagnostic-logs)
- [MITRE ATT&CK T1648](https://attack.mitre.org/techniques/T1648/)
- [MITRE ATT&CK T1505.003](https://attack.mitre.org/techniques/T1505/003/)
