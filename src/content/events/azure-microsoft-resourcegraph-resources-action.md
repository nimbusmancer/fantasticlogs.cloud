---
title: Microsoft.ResourceGraph/resources/action
description: "Executes an Azure Resource Graph KQL query to enumerate Azure cloud resources across subscriptions and management groups."
tactics:
  - discovery
techniques:
  - T1580
csp: Azure
service: Azure - Resource Graph
tags: ["Azure", "Resource Graph", "Discovery"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; whether read-only Resource Graph POST queries reliably emit tenant-level AzureActivity entries and include query metadata awaits lab capture."
---

### Event

Executes a `POST /providers/Microsoft.ResourceGraph/resources` KQL query against Azure Resource Graph (ARG), returning an indexed inventory of Azure resources (VMs, storage accounts, Key Vaults, SQL servers, network security groups, managed identities, and custom metadata) across every subscription where the caller holds at least `Reader` access.

### Security Context

Azure Resource Graph lets an adversary with low-privilege `Reader` access rapidly inventory an entire multi-subscription Azure estate in a single API call (`T1580`), replacing slow per-resource-provider `GET` loops. Post-compromise scripts routinely query ARG to locate Key Vaults, public storage accounts, VMs with privileged Managed Identities, or Automation Accounts. Because the Azure Portal, Azure Policy, FinOps platforms, and IaC drift scanners rely heavily on ARG, baselines are noisy—and defenders must also verify whether ARG queries are actually captured in their Activity Log pipeline, because ARM read-style queries frequently bypass subscription-scoped Administrative logs.

### Log Source

Azure Activity Log (`Administrative` category, tenant-level scope), with `operationName.value: Microsoft.ResourceGraph/resources/action` where recorded. **Telemetry caveat:** Azure Resource Manager omits most read-only operations from subscription-scoped Activity Logs, and tenant-level Resource Graph queries may not appear in standard subscription `AzureActivity` exports unless tenant-level Activity/Diagnostic logging is configured (and even when logged, the KQL request body is typically omitted). Treat captured-log lab validation as mandatory before building high-confidence detections on this operation alone.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Azure Resource Graph inventory query (`Microsoft.ResourceGraph/resources/action`). |
| `caller` | User, service principal, or managed identity executing the cross-subscription query; check `claims.appid` and `claims.ipaddr`. |
| `authorization.scope` | Tenant-level ARM scope (`/providers/Microsoft.ResourceGraph`) reflecting cross-subscription reach. |
| `status.value` | Recorded outcome (`Succeeded` vs. `Failed`) paired with `subStatus.value`. |
| `claims.uti` | Links the ARM request directly to the originating Entra ID sign-in record. |
| `correlationId` | Correlates bulk inventory queries with immediate follow-on resource access across subscriptions. |

### What to Investigate

1. Confirm whether your environment actually emits `Microsoft.ResourceGraph/resources/action` to `AzureActivity` (validate with `az graph query -q "Resources | count"` in a test lab) and supplement with ARM sign-in monitoring when ARG queries are absent.
2. Inspect `caller`, `claims.ipaddr`, and `claims.appid` (for example, Azure CLI `04b07795-8ddb-461a-bbee-02f9e1bf7b46` vs. Azure Portal `c44b4083-3bb0-49c1-b47d-974e53cbdf3c`) to distinguish automated CLI recon from routine Portal browsing.
3. Correlate with [Microsoft Graph directory reconnaissance](/events/azure-microsoftgraphactivitylogs-directory-recon/) and [non-interactive user sign-ins](/events/azure-entra-signinlogs-noninteractive/) for ARM (`797f4846-ba00-4fd7-ba43-dac1f8f63013`).
4. Pivot forward in time for targeted follow-on actions against high-value assets discovered via ARG, such as [Key Vault secret reads](/events/azure-microsoft-keyvault-vaults-secrets-read/), [storage key listings](/events/azure-microsoft-storage-storageaccounts-listkeys-action/), or [VM Run Command](/events/azure-microsoft-compute-virtualmachines-runcommand-action/).

### Sample Event

**Synthetic scenario.** The sample illustrates a tenant-scoped `Microsoft.ResourceGraph/resources/action` event initiated by Draco Malfoy over Azure CLI from an external IP address.

Exact field presence, tenant-level Activity Log emission behavior, and `properties` payload contents remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.ResourceGraph/resources/action",
    "scope": "/providers/Microsoft.ResourceGraph"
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
    "uti": "argQry013ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000121",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000122",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:49:18.3102944Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000123",
  "operationName": {
    "value": "Microsoft.ResourceGraph/resources/action",
    "localizedValue": "Resource Graph Query"
  },
  "resourceGroupName": "",
  "resourceProviderName": {
    "value": "Microsoft.ResourceGraph",
    "localizedValue": "Microsoft.ResourceGraph"
  },
  "resourceType": {
    "value": "Microsoft.ResourceGraph/resources",
    "localizedValue": "Microsoft.ResourceGraph/resources"
  },
  "resourceId": "/providers/Microsoft.ResourceGraph",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T17:49:19.1045120Z",
  "subscriptionId": "",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/providers/Microsoft.ResourceGraph/resources",
    "message": "Microsoft.ResourceGraph/resources/action",
    "hierarchy": "10000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Resource Graph overview](https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview)
- [Azure Resource Graph REST API: Resources](https://learn.microsoft.com/en-us/rest/api/azureresourcegraph/resourcegraph/resources/resources)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log-schema)
- [MITRE ATT&CK T1580](https://attack.mitre.org/techniques/T1580/)
