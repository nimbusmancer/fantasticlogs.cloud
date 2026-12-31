---
title: Microsoft.ManagedIdentity/userAssignedIdentities/assign/action
description: "Authorizes attaching an existing user-assigned managed identity to a resource."
tactics:
  - privilege-escalation
techniques:
  - T1548.005
csp: Azure
service: Azure - Managed Identity
tags: ["Azure", "Managed Identity"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Activity Log schema & Managed Identities docs; MITRE ATT&CK v19.1). Synthetic host-resource virtualMachines/write illustration; userAssignedIdentities/assign/action has no standalone Activity Log event."
---

### Event

`Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` is an Azure RBAC linked-scope authorization permission checked on the managed identity itself, not a standalone callable endpoint. Attaching a user-assigned managed identity to a resource (such as a VM, App Service, Function App, or AKS cluster) requires both write access to the target resource and `assign/action` on the managed identity (included in *Managed Identity Operator* and *Managed Identity Contributor*). Assignment makes the identity available to the workload via IMDS; it does not create new role grants on other resources.

### Security Context

Attaching a more privileged user-assigned managed identity to an attacker-controlled workload passes an existing cloud identity onto a compute resource (`T1548.005`, cross-cloud parity with AWS `iam:PassRole` / `AssociateIamInstanceProfile` and GCP `iam.serviceAccounts.actAs` / `compute.instances.setServiceAccount`), enabling privilege escalation if the workload can request tokens from Azure IMDS (`169.254.169.254`) and use them. The identity name alone does not establish its grants, workload control, or successful token use.

### Log Source

There is **no** standalone `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action` Azure Activity Log event. Hunt on the target host resource’s **Administrative** Activity Log write operation — such as `Microsoft.Compute/virtualMachines/write` (illustrated below), `Microsoft.Web/sites/write`, or `Microsoft.ContainerService/managedClusters/write` — inspecting `properties.requestbody` for `identity.userAssignedIdentities`. Denied attempts appear as `Failed` host-resource writes with `LinkedAuthorizationFailed` citing `Microsoft.ManagedIdentity/userAssignedIdentities/assign/action`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Underlying host-resource write triggering the `assign/action` check (here `Microsoft.Compute/virtualMachines/write`). |
| `caller` | Principal attaching the user-assigned identity; inspect `claims.ipaddr` and `claims.appid`. |
| `resourceId` | Host compute/workload resource receiving the managed identity attachment. |
| `properties.requestbody` | Captures `identity.type` (`UserAssigned` or `SystemAssigned, UserAssigned`) and `identity.userAssignedIdentities` resource IDs when exported. |
| `status.value` | Outcome (`Succeeded` vs. `Failed`, where missing `assign/action` produces `LinkedAuthorizationFailed`). |
| `correlationId` | Correlates identity attachment with immediately following Run Command execution or managed-identity sign-ins. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target host resource, attached identity, and timing with an approved deployment.
2. Verify both host-resource write and identity-assignment authority, and compare the resource’s previous and new `identity` blocks (check companion [VM write](/events/azure-microsoft-compute-virtualmachines-write-customscript/) and [Run Command](/events/azure-microsoft-compute-virtualmachines-runcommand-action/) events).
3. Resolve the managed identity’s Entra service-principal ID and actual [Azure RBAC role assignments](/events/azure-microsoft-authorization-roleassignments-write/), scopes, and access restrictions.
4. Correlate [Entra Managed Identity sign-in logs](/events/azure-entra-signinlogs-managedidentity/) (`AADManagedIdentitySignInLogs`) and downstream resource activity before asserting privilege escalation.

### Sample Event

**Synthetic scenario.** Because `assign/action` emits no standalone Activity Log record, this sample illustrates the actual host-resource `Microsoft.Compute/virtualMachines/write` (`PATCH`) Activity Log event emitted when attaching `umi-graphorn-admin` to `vm-demiguise-infer-001`. Request body presence varies by Activity Log export pipeline; no IMDS token request or effective role grant is shown.

Exact field presence, payload nesting, identity/session details, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Compute/virtualMachines/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "aud": "https://management.core.windows.net/",
    "iss": "https://sts.windows.net/10000000-0000-4000-8000-000000000001/",
    "appid": "04b07795-8ddb-461a-bbee-02f9e1bf7b46",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud"
  },
  "correlationId": "90000000-0000-4000-8000-000100001100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000100001101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:24:11.5128194Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000100001110",
  "operationName": {
    "value": "Microsoft.Compute/virtualMachines/write",
    "localizedValue": "Create or Update Virtual Machine"
  },
  "resourceGroupName": "rg-fantasticlogs-prod",
  "resourceProviderName": {
    "value": "Microsoft.Compute",
    "localizedValue": "Microsoft.Compute"
  },
  "resourceType": {
    "value": "Microsoft.Compute/virtualMachines",
    "localizedValue": "Microsoft.Compute/virtualMachines"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:24:12.0418273Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001",
    "message": "Microsoft.Compute/virtualMachines/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001",
    "requestbody": "{\"identity\":{\"type\":\"UserAssigned\",\"userAssignedIdentities\":{\"/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.ManagedIdentity/userAssignedIdentities/umi-graphorn-admin\":{}}}}"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000100001112",
    "clientIpAddress": "203.0.113.66",
    "method": "PATCH",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-fantasticlogs-prod/providers/Microsoft.Compute/virtualMachines/vm-demiguise-infer-001?api-version=2024-03-01"
  },
  "identity": null
}
```

### Sources

- [Managed identities for Azure resources FAQ](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/managed-identities-faq)
- [Configure managed identities for Azure resources on a VM](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-configure-managed-identities)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
