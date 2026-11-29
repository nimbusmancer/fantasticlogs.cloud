---
title: Microsoft.Authorization/policyAssignments/delete
description: "Deletes an Azure Policy assignment from a management group, subscription, or resource group, removing preventive or auditing guardrails."
tactics:
  - defense-impairment
techniques:
  - T1685
csp: Azure
service: Azure - Policy
tags: ["Azure", "Azure Policy", "Governance"]
reviewNote: "Full audit reviewed: November 29, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log scope formatting for management-group vs. subscription policy assignment deletes awaits lab capture."
---

### Event

Deletes an Azure Policy assignment (`Microsoft.Authorization/policyAssignments`) scoped to a management group, subscription, resource group, or individual resource. Deleting an assignment immediately removes the policy's enforcement effects (`Deny`, `DeployIfNotExists`, `Modify`, `Audit`)—for example, policies blocking public storage blobs, restricting VM regions/SKUs, requiring Defender agents, or mandating diagnostic logging.

### Security Context

Removing Azure Policy assignments is the Azure equivalent of detaching an AWS Service Control Policy or GCP Organization Policy constraint (`T1685`). An attacker holding `Owner` or `Resource Policy Contributor` can delete guardrails that block public IP creation, unapproved GPU/cryptomining VM SKUs, public storage account access, or diagnostic log tampering before executing follow-on staging or exfiltration. Cloud landing-zone refactoring and IaC pipeline updates also delete and recreate assignments, so compare the actor and target assignment against authorized IaC service principals.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Authorization/policyAssignments/delete`. Note that assignments deleted at a **management group** scope appear in management-group/tenant Activity Logs rather than individual subscription logs unless explicitly routed.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Azure Policy guardrail deletion (`Microsoft.Authorization/policyAssignments/delete`). |
| `caller` | Principal deleting the policy assignment; verify IaC pipeline or authorized governance admin identity. |
| `resourceId` | Scope (management group, subscription, or resource group) and exact name of the removed policy assignment. |
| `claims.ipaddr` | Source IP issuing the deletion; pair with `claims.appid` to spot interactive CLI/Portal edits vs. CI/CD runs. |
| `status.value` | Outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`OK` / `NoContent`). |
| `correlationId` | Correlates policy removal with immediate non-compliant resource deployments or policy exemptions. |

### What to Investigate

1. Identify which built-in or custom policy definition/initiative the deleted assignment enforced (for example, `Deny-Storage-Public-Access`, `Allowed-VM-SKUs`, or `Deploy-Diagnostics-Settings`).
2. Verify whether the actor is an approved governance IaC principal (`Owner` / `Resource Policy Contributor`) and inspect companion [policy exemption writes](/events/azure-microsoft-authorization-policyexemptions-write/) or [resource lock deletions](/events/azure-microsoft-authorization-locks-delete/).
3. Search `AzureActivity` immediately after the deletion for resource writes that the removed policy previously blocked (such as [storage account updates](/events/azure-microsoft-storage-storageaccounts-write/), [NSG rule writes](/events/azure-microsoft-network-networksecuritygroups-securityrules-write/), or [container deployments](/events/azure-microsoft-containerinstance-containergroups-write/)).
4. Re-apply the policy assignment via IaC and verify compliance evaluation status.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy deleting a subscription-level Azure Policy assignment (`deny-public-blob-access`) via Azure CLI.

Exact field presence, `properties` serialization, and management-group scope logging remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Authorization/policyAssignments/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/policyAssignments/deny-public-blob-access"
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
    "uti": "polDel014ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000131",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000132",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:30:11.2194022Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000133",
  "operationName": {
    "value": "Microsoft.Authorization/policyAssignments/delete",
    "localizedValue": "Delete policy assignment"
  },
  "resourceGroupName": "",
  "resourceProviderName": {
    "value": "Microsoft.Authorization",
    "localizedValue": "Microsoft.Authorization"
  },
  "resourceType": {
    "value": "Microsoft.Authorization/policyAssignments",
    "localizedValue": "Microsoft.Authorization/policyAssignments"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/policyAssignments/deny-public-blob-access",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T18:30:11.9810421Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/policyAssignments/deny-public-blob-access",
    "message": "Microsoft.Authorization/policyAssignments/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Policy REST API: Policy Assignments - Delete](https://learn.microsoft.com/en-us/rest/api/policy/policy-assignments/delete)
- [Azure Policy: Overview of Azure Policy](https://learn.microsoft.com/en-us/azure/governance/policy/overview)
- [MITRE ATT&CK T1685](https://attack.mitre.org/techniques/T1685/)
