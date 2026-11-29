---
title: Microsoft.Management/managementGroups/subscriptions/write
description: "Moves or associates an Azure subscription with a different Management Group, changing inherited Azure Policy, RBAC, and Defender governance."
tactics:
  - defense-impairment
  - privilege-escalation
  - persistence
techniques:
  - T1685
  - T1098.003
csp: Azure
service: Azure - Authorization
tags: ["Azure", "Management Groups", "Governance"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; tenant-level Directory Activity Log routing for Microsoft.Management/managementGroups operations awaits lab capture."
---

### Event

Associates or moves an Azure subscription under a target Azure Management Group (`Microsoft.Management/managementGroups/subscriptions/write`), or reparents a child management group (`Microsoft.Management/managementGroups/write`). Moving a subscription immediately alters which management-group-scoped Azure Policies, RBAC role assignments, and Defender/Sentinel governance initiatives the subscription inherits.

### Security Context

Moving a production subscription out of a hardened landing-zone Management Group (for example, from `mg-prod-restricted` into `mg-sandbox` or the tenant root) allows an adversary with `Management Group Contributor` to strip inherited `Deny` Azure Policies and security RBAC controls in a single move without deleting any policy assignment directly (`T1685`, `T1098.003`)—Azure's equivalent of moving an AWS account out of an SCP-guarded OU or changing a GCP project's parent folder. Conversely, moving a subscription into a Management Group where the attacker holds `Owner` grants instant inherited access across that subscription. Because management-group restructures are rare, planned landing-zone events, any ad-hoc subscription reparenting is a high-signal governance alert.

### Log Source

Azure Tenant-Level Directory Activity Log (`Administrative` category), with `operationName.value: Microsoft.Management/managementGroups/subscriptions/write` (also monitor `Microsoft.Management/managementGroups/write` and `subscriptions/delete`). Note that Management Group actions are tenant-scoped (`subscriptionId: ""`) and require Entra/Directory-level Activity Log routing or Management Group diagnostic settings to land in Log Analytics.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Moves an Azure subscription into a target Management Group (`Microsoft.Management/managementGroups/subscriptions/write`). |
| `caller` | Principal modifying Management Group hierarchy; verify against approved platform-landing-zone automation. |
| `resourceId` | Tenant-scoped ARM path identifying both the destination Management Group (`mg-sandbox-unrestricted`) and moved subscription GUID. |
| `claims.ipaddr` | Source IP issuing the reparenting call; correlate with `claims.appid` and Entra sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` vs. `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates subscription reparenting with immediately following policy-violating deployments inside that subscription. |

### What to Investigate

1. Identify the moved subscription GUID and its previous versus destination Management Group in `resourceId` to determine which Azure Policies and security RBAC assignments were lost or gained.
2. Check for preceding [Global Admin Elevate Access](/events/azure-microsoft-authorization-elevateaccess-action/) (which grants `User Access Administrator` at `/` root scope!) or companion [policy assignment deletions](/events/azure-microsoft-authorization-policyassignments-delete/) and [policy exemptions](/events/azure-microsoft-authorization-policyexemptions-write/).
3. Pivot into the moved subscription's `AzureActivity` log immediately following `eventTimestamp` for non-compliant deployments (public storage, unapproved GPU SKUs, firewall openings) that the old Management Group would have denied.
4. Move the subscription back to its compliant Management Group and restrict `Microsoft.Management/managementGroups/*` write rights via PIM and landing-zone IaC.

### Sample Event

**Synthetic scenario.** Draco moves production subscription `20000000-0000-4000-8000-000000000001` into an unrestricted Management Group (`mg-sandbox-unrestricted`) via Azure CLI. Exact tenant-level Activity Log serialization remains unverified against a live lab capture.

```json
{
  "authorization": {
    "action": "Microsoft.Management/managementGroups/subscriptions/write",
    "scope": "/providers/Microsoft.Management/managementGroups/mg-sandbox-unrestricted/subscriptions/20000000-0000-4000-8000-000000000001"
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
    "uti": "mgSub004ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000400000031",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000400000032",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T19:29:14.2104822Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000400000033",
  "operationName": {
    "value": "Microsoft.Management/managementGroups/subscriptions/write",
    "localizedValue": "Create Management Group Subscription"
  },
  "resourceGroupName": "",
  "resourceProviderName": {
    "value": "Microsoft.Management",
    "localizedValue": "Microsoft.Management"
  },
  "resourceType": {
    "value": "Microsoft.Management/managementGroups/subscriptions",
    "localizedValue": "Microsoft.Management/managementGroups/subscriptions"
  },
  "resourceId": "/providers/Microsoft.Management/managementGroups/mg-sandbox-unrestricted/subscriptions/20000000-0000-4000-8000-000000000001",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T19:29:14.9012833Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/providers/Microsoft.Management/managementGroups/mg-sandbox-unrestricted/subscriptions/20000000-0000-4000-8000-000000000001",
    "message": "Microsoft.Management/managementGroups/subscriptions/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Management Groups REST API: Management Group Subscriptions - Create](https://learn.microsoft.com/en-us/rest/api/managementgroups/management-group-subscriptions/create)
- [Organize your resources with Azure management groups](https://learn.microsoft.com/en-us/azure/governance/management-groups/overview)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
