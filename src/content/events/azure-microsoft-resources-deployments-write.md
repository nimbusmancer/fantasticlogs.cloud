---
title: Microsoft.Resources/deployments/write
description: "Creates or executes an Azure Resource Manager (ARM) template or Bicep deployment at resource group, subscription, management group, or tenant scope."
tactics:
  - execution
techniques:
  - T1072
csp: Azure
service: Azure - Resource Manager
tags: ["Azure", "ARM", "Deployments"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Deployments CLI & Tenant Activity Logs REST API docs; MITRE ATT&CK v19.1). Sample is synthetic; Activity Log nested template and deploymentScripts correlation fields await lab capture."
---

### Event

Submits an Azure Resource Manager (ARM) JSON template or compiled Bicep deployment (`Microsoft.Resources/deployments/write`). A single deployment can atomically provision VMs, VM Custom Script Extensions, role assignments, storage accounts, networking changes, or `Microsoft.Resources/deploymentScripts` resources—which execute arbitrary Azure CLI or PowerShell scripts inside a Microsoft-managed container instance under a supplied user-assigned Managed Identity.

### Security Context

ARM template deployments provide a native cloud infrastructure-as-code orchestration mechanism (`T1072`, matching AWS CloudFormation `CreateStack`). Adversaries use ARM templates and `deploymentScripts` to deploy VM extensions at scale (which emit their own `extensions/write` events), run arbitrary PowerShell/Bash code with an attached user-assigned Managed Identity without logging into a VM, or use `Complete` deployment mode (`mode: "Complete"`) to destructively wipe unreferenced resources in a resource group. Because legitimate Terraform/Bicep pipelines and Azure Portal wizards emit `deployments/write` constantly, prioritize unexpected callers, interactive CLI/Portal submissions to production resource groups, deployments spawning `Microsoft.Resources/deploymentScripts/write`, and unexpected `Complete` mode runs.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Resources/deployments/write`. **Scope caveat:** resource-group and subscription deployments emit to the Subscription Activity Log (exportable via subscription diagnostic settings); management-group deployments emit to the Management Group Activity Log (exportable via Management Group diagnostic settings); and **tenant-scoped deployments** emit to **Directory Activity**, which does **not** support Azure Monitor Diagnostic Settings export and must be polled via the Tenant Activity Logs REST API (`GET /providers/Microsoft.Insights/eventtypes/management/values`) or inspected in the Azure Portal Directory Activity blade. The Activity Log records deployment metadata and status but does not inline the full template JSON; inspect deployment history (`az deployment group show` / `Microsoft.Resources/deployments/operations`) and correlate child operations sharing the same `correlationId`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM template deployment submission (`Microsoft.Resources/deployments/write`). |
| `caller` | Principal submitting the template; distinguish approved IaC service principals from interactive user sessions. |
| `resourceId` | Target deployment scope (resource group, subscription, or management group) and deployment name. |
| `claims.ipaddr` | Source IP submitting the deployment; pair with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed` / `Accepted`) paired with `subStatus.value`. |
| `correlationId` | Critical pivot field: joins the parent `deployments/write` to every child resource write (extensions, RBAC, `deploymentScripts`, containers) created by the template. |

### What to Investigate

1. Pivot on `correlationId` in `AzureActivity` to enumerate every child resource provisioned by the template—especially `Microsoft.Resources/deploymentScripts/write`, [VM extensions](/events/azure-microsoft-compute-virtualmachines-extensions-write/), [VM CustomScript writes](/events/azure-microsoft-compute-virtualmachines-write-customscript/), [role assignments](/events/azure-microsoft-authorization-roleassignments-write/), or [ACI container groups](/events/azure-microsoft-containerinstance-containergroups-write/).
2. Inspect deployment metadata via `az deployment group show --resource-group <rg> --name <deployment>` to check `properties.mode` (`Incremental` vs. `Complete`), `properties.parameters`, and external `properties.templateLink.uri` URLs, and retrieve the deployed template JSON via `az deployment group export --resource-group <rg> --name <deployment>` to inspect inline `scriptContent` or `primaryScriptUri` inside `deploymentScripts` (use `az deployment sub`, `mg`, or `tenant` equivalents for non-resource-group scopes).
3. Verify whether a `deploymentScripts` resource attached a privileged user-assigned Managed Identity via [Managed Identity assignment](/events/azure-microsoft-managedidentity-userassignedidentities-assign-action/) and review [Managed Identity sign-ins](/events/azure-entra-signinlogs-managedidentity/).
4. Confirm whether the deployment matches a tracked CI/CD pipeline run or approved change ticket.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy submitting an ARM deployment (`deploy-script-diag-01`) into `rg-occamy-pipeline` via Azure CLI.

Exact field presence, deployment-scope variations (subscription/tenant vs. resource group), and `properties` serialization remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Resources/deployments/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Resources/deployments/deploy-script-diag-01"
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
    "uti": "armDep021ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000201",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000202",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:55:14.2104829Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000203",
  "operationName": {
    "value": "Microsoft.Resources/deployments/write",
    "localizedValue": "Create or Update Deployment"
  },
  "resourceGroupName": "rg-occamy-pipeline",
  "resourceProviderName": {
    "value": "Microsoft.Resources",
    "localizedValue": "Microsoft.Resources"
  },
  "resourceType": {
    "value": "Microsoft.Resources/deployments",
    "localizedValue": "Microsoft.Resources/deployments"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Resources/deployments/deploy-script-diag-01",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:55:14.9201833Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-occamy-pipeline/providers/Microsoft.Resources/deployments/deploy-script-diag-01",
    "message": "Microsoft.Resources/deployments/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Resource Manager REST API: Deployments - Create Or Update](https://learn.microsoft.com/en-us/rest/api/resources/deployments/create-or-update)
- [Azure Resource Manager: Use deployment scripts in Bicep and ARM templates](https://learn.microsoft.com/en-us/azure/azure-resource-manager/templates/deployment-script-template)
- [MITRE ATT&CK T1072](https://attack.mitre.org/techniques/T1072/)
