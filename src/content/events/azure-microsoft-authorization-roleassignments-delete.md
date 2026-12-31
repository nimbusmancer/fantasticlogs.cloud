---
title: Microsoft.Authorization/roleAssignments/delete
description: "Deletes an Azure RBAC role assignment."
tactics:
  - impact
techniques:
  - T1531
csp: Azure
service: Azure - Authorization
tags: ["Azure", "Authorization"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn docs & MITRE ATT&CK v19.1). Sample is synthetic; Activity Log responseBody inclusion and claims serialization await lab capture."
---

### Event

Removes the grant represented by a role-assignment resource. Resolve its principal, role definition, and scope from available response data or earlier inventory. Other direct, group-based, or inherited assignments can preserve access, and authorization changes can take time to propagate.

### Security Context

Malicious revocation may deny account access (`T1531`). Routine offboarding and least-privilege cleanup use the same API. Removing one Reader assignment does not prove the whole security team lost visibility or that the user lost every access path.

### Log Source

Azure Activity Log, Administrative category, with `operationName.value: Microsoft.Authorization/roleAssignments/delete`. Inspect `status`/`subStatus` and related records; an accepted asynchronous request is not final resource-state evidence. Request and response bodies are optional and export-dependent.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | ARM role-assignment deletion (`Microsoft.Authorization/roleAssignments/delete`). |
| `caller` | Principal revoking the role assignment; inspect `claims.ipaddr` and `claims.appid` for client context. |
| `resourceId` | Full ARM path and GUID of the deleted role-assignment object and its scope. |
| `properties.responseBody` | Deleted assignment JSON (`principalId`, `roleDefinitionId`, `scope`) if included by the export pipeline. |
| `status.value` | Recorded outcome (`Succeeded` or `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates revocation with parallel role grants or responder lockout activity. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved workflow.
2. Verify the revocation request and resolve the affected principal, role definition, and scope.
3. Evaluate remaining assignments (including companion [role assignment writes](/events/azure-microsoft-authorization-roleassignments-write/)), group memberships, inherited access, and propagation.
4. Correlate access failures and incident-response disruption before asserting lockout.

### Sample Event

**Synthetic scenario.** The illustrative response identifies a subscription Reader grant for Neville. Remaining permissions and actual loss of visibility are unknown.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Authorization/roleAssignments/delete",
    "scope": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/60000000-0000-4000-8000-000000000100"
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
  "correlationId": "90000000-0000-4000-8000-000001111100",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-000001111101",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T20:32:18.4172593Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-000001111110",
  "operationName": {
    "value": "Microsoft.Authorization/roleAssignments/delete",
    "localizedValue": "Delete role assignment"
  },
  "resourceGroupName": "",
  "resourceProviderName": {
    "value": "Microsoft.Authorization",
    "localizedValue": "Microsoft.Authorization"
  },
  "resourceType": {
    "value": "Microsoft.Authorization/roleAssignments",
    "localizedValue": "Microsoft.Authorization/roleAssignments"
  },
  "resourceId": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/60000000-0000-4000-8000-000000000100",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T20:32:18.9148229Z",
  "subscriptionId": "20000000-0000-4000-8000-000000000001",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "statusCode": "OK",
    "serviceRequestId": null,
    "responseBody": "{\"properties\":{\"roleDefinitionId\":\"/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7\",\"principalId\":\"30000000-0000-4000-8000-000000000100\",\"principalType\":\"User\",\"scope\":\"/subscriptions/20000000-0000-4000-8000-000000000001\",\"createdOn\":\"2025-09-12T08:14:03.0184217Z\",\"updatedOn\":\"2025-09-12T08:14:03.0184217Z\",\"createdBy\":\"30000000-0000-4000-8000-000000000001\",\"updatedBy\":\"30000000-0000-4000-8000-001010011010\"},\"id\":\"/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/60000000-0000-4000-8000-000000000100\",\"type\":\"Microsoft.Authorization/roleAssignments\",\"name\":\"60000000-0000-4000-8000-000000000100\"}",
    "eventCategory": "Administrative",
    "entity": "/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/60000000-0000-4000-8000-000000000100",
    "message": "Microsoft.Authorization/roleAssignments/delete",
    "hierarchy": "10000000-0000-4000-8000-000000000001/20000000-0000-4000-8000-000000000001"
  },
  "relatedEvents": [],
  "httpRequest": {
    "clientRequestId": "90000000-0000-4000-8000-000001111111",
    "clientIpAddress": "203.0.113.66",
    "method": "DELETE",
    "uri": "https://management.azure.com/subscriptions/20000000-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/60000000-0000-4000-8000-000000000100?api-version=2022-04-01"
  },
  "identity": null
}
```

### Sources

- [Azure REST API: Role Assignments - Delete](https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/delete?view=rest-authorization-2022-04-01)
- [Azure RBAC: Understand role assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1531](https://attack.mitre.org/techniques/T1531/)
