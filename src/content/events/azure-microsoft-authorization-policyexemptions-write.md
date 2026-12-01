---
title: Microsoft.Authorization/policyExemptions/write
description: "Creates or updates an Azure Policy exemption, selectively bypassing preventive or compliance guardrails for a targeted scope."
tactics:
  - defense-impairment
techniques:
  - T1484
csp: Azure
service: Azure - Policy
tags: ["Azure", "Azure Policy", "Governance"]
reviewNote: "Full audit reviewed: November 30, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log requestbody/properties serialization for policyExemptions/write awaits lab capture."
---

### Event

Creates or modifies an Azure Policy exemption (`Microsoft.Authorization/policyExemptions`) at a management group, subscription, resource group, or individual resource scope. A policy exemption instructs Azure Policy to skip evaluating one or more assigned policies (`Waiver` or `Mitigated`) for the exempted hierarchy, allowing actions that a `Deny` policy would otherwise block while leaving the parent policy assignment visually intact.

### Security Context

Creating a scoped policy exemption is a stealthier tenant/governance policy modification alternative to deleting an entire policy assignment (`T1484`). Whereas deleting a tenant or subscription policy assignment immediately trips drift alerts across all resources, carving out a single resource group or subscription exemption lets an attacker bypass `Deny` guardrails (such as allowed VM locations/SKUs, Key Vault firewall mandates, or public-access blocks) with minimal noise. Approved security exception processes also create time-bound exemptions, so check the exemption scope, expiration date (`expiresOn`), and ticket justification.

### Log Source

Azure Activity Log (`Administrative` category), with `operationName.value: Microsoft.Authorization/policyExemptions/write`. Activity Logs do not always include the full JSON request body (`policyAssignmentId`, `exemptionCategory`, `expiresOn`), so inspect the live exemption object via ARM or Azure Resource Graph during triage.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Azure Policy exemption creation or edit (`Microsoft.Authorization/policyExemptions/write`). |
| `caller` | Principal carving out the exemption; verify `Resource Policy Contributor` or `Security Admin` authorization. |
| `resourceId` | Exact scope exempted (subscription, resource group, or resource) and the exemption resource name. |
| `claims.ipaddr` | Source IP submitting the exemption write; correlate with `claims.appid` and sign-in logs. |
| `status.value` | Recorded outcome (`Succeeded` / `Failed`) paired with `subStatus.value` (`Created` / `OK`). |
| `correlationId` | Correlates the exemption write with subsequent non-compliant deployments inside the exempted scope. |

### What to Investigate

1. Retrieve the created exemption resource via ARM (`az policy exemption show`) to inspect `policyAssignmentId`, `exemptionCategory` (`Waiver` vs. `Mitigated`), `expiresOn` (missing expiration = indefinite bypass), and `description`.
2. Confirm whether the exemption maps to a tracked security exception ticket and check companion [policy assignment deletions](/events/azure-microsoft-authorization-policyassignments-delete/) or [Defender alert suppression rules](/events/azure-microsoft-security-alertssuppressionrules-write/).
3. Review all `AzureActivity` writes inside the exempted resource group or subscription shortly after the exemption succeeded (for example, deploying restricted SKUs, opening firewalls, or exposing storage).
4. Delete unauthorized exemptions and remediate any non-compliant resources deployed during the bypass window.

### Sample Event

**Synthetic scenario.** The sample records Draco Malfoy creating a resource-group-level Azure Policy exemption (`exempt-temp-storage-public`) under `rg-draco-staging-666` via Azure CLI.

Exact field presence, `properties` serialization, and request-body omission remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Authorization/policyExemptions/write",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.Authorization/policyExemptions/exempt-temp-storage-public"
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
    "uti": "polExm015ExampleUtid01",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-000200000141",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000200000142",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T18:31:04.5102941Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000200000143",
  "operationName": {
    "value": "Microsoft.Authorization/policyExemptions/write",
    "localizedValue": "Create or update policy exemption"
  },
  "resourceGroupName": "rg-draco-staging-666",
  "resourceProviderName": {
    "value": "Microsoft.Authorization",
    "localizedValue": "Microsoft.Authorization"
  },
  "resourceType": {
    "value": "Microsoft.Authorization/policyExemptions",
    "localizedValue": "Microsoft.Authorization/policyExemptions"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.Authorization/policyExemptions/exempt-temp-storage-public",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "Created",
    "localizedValue": "Created (HTTP Status Code: 201)"
  },
  "submissionTimestamp": "2026-04-15T18:31:05.1184290Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "Created",
    "serviceRequestId": null,
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/resourceGroups/rg-draco-staging-666/providers/Microsoft.Authorization/policyExemptions/exempt-temp-storage-public",
    "message": "Microsoft.Authorization/policyExemptions/write",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": []
}
```

### Sources

- [Azure Policy: Understand Azure Policy exemption structure](https://learn.microsoft.com/en-us/azure/governance/policy/concepts/exemption-structure)
- [Azure Policy REST API: Policy Exemptions - Create Or Update](https://learn.microsoft.com/en-us/rest/api/policy/policy-exemptions/create-or-update)
- [MITRE ATT&CK T1484](https://attack.mitre.org/techniques/T1484/)
