---
title: Microsoft.Authorization/elevateAccess/action
description: "Grants an Entra Global Administrator Azure User Access Administrator at root scope."
tactics:
  - privilege-escalation
  - persistence
techniques:
  - T1548.005
  - T1098.003
csp: Azure
service: Azure - Authorization
tags: ["Azure", "Authorization"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn elevate-access-global-admin & Entra AuditLogs docs; MITRE ATT&CK v19.1). Sample is synthetic; tenant-level Directory Activity Log routing and claims serialization await lab capture."
---

### Event

Allows a Global Administrator to obtain User Access Administrator at Azure root scope (`/`), covering associated subscriptions and management groups. Root scope is not the tenant root management-group resource. The role permits access management; it is not itself Owner or unrestricted data-plane access.

### Security Context

Unauthorized break-glass elevation grants immediate root-scope Azure privileges (`T1548.005`, Azure peer to AWS `AssumeRoot`) and creates a standing `User Access Administrator` cloud-role assignment (`T1098.003`) that persists even after a PIM-activated Global Administrator session expires. Recovery administration is a legitimate use. It starts with Entra Global Administrator authority; it does not grant that directory role. Additional assignments may provide broader resource access.

### Log Source

Azure Activity Log (tenant-level Directory Activity), Administrative category, with `operationName.value: Microsoft.Authorization/elevateAccess/action`. `POST /providers/Microsoft.Authorization/elevateAccess` is a synchronous `200 OK` operation; request and response bodies are optional and export-dependent. **Critical SIEM collection gap:** Azure Monitor Diagnostic Settings cannot be configured at tenant root scope (`/`) to stream Directory Activity logs into `AzureActivity`—tenant Directory Activity is only viewable in the Azure Portal (`Monitor > Activity log > Directory Activity`) or by polling the tenant REST API (`GET /providers/Microsoft.Insights/eventtypes/management/values`). For automated SIEM/Microsoft Sentinel alerting, query Microsoft Entra ID `AuditLogs` on `LoggedByService == "Azure RBAC (Elevated Access)"`, `Category == "AzureRBACRoleManagementElevateAccess"`, and `OperationName == "User has elevated their access to User Access Administrator for their Azure Resources"` (with removal recorded as `"The role assignment of User Access Administrator has been removed from the user"`).

### Key Fields

| Field | Investigation value |
| --- | --- |
| `operationName.value` | Tenant-level elevation operation (`Microsoft.Authorization/elevateAccess/action`). |
| `caller` | Global Administrator UPN invoking elevation; cross-check `claims.ipaddr` and `claims.wids` (`62e90394-69f5-4237-9190-012177145e10`). |
| `authorization.scope` | `/providers/Microsoft.Authorization` (tenant-level operation where an empty `subscriptionId` is expected). |
| `tenantId` | Microsoft Entra tenant identifier receiving root-scope User Access Administrator elevation. |
| `status.value` | Recorded outcome (`Succeeded` or `Failed`) paired with `subStatus.value`. |
| `correlationId` | Correlates elevation with immediate root-scope or subscription RBAC role assignments. |

### What to Investigate

1. Confirm the recorded outcome and compare actor, target, and timing with an approved break-glass/recovery ticket.
2. Verify Global Administrator status or [PIM activation](/events/azure-pim-role-activation-completed/) (or prior [direct role grant](/events/azure-add-member-to-role/)) and the approved reason for elevation.
3. Inspect the resulting User Access Administrator assignment at `/` and any subsequent [Azure RBAC role assignments](/events/azure-microsoft-authorization-roleassignments-write/).
4. Verify elevated access was removed when no longer needed; deactivating PIM Global Administrator does not itself remove this separate root assignment.

### Sample Event

**Synthetic scenario.** The sample records an elevation request by a Global Administrator. It does not show subsequent Owner assignment or resource manipulation.

Exact field presence, modified-property names, payload nesting, and timestamp formatting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "authorization": {
    "action": "Microsoft.Authorization/elevateAccess/action",
    "scope": "/providers/Microsoft.Authorization"
  },
  "caller": "draco@fantasticlogs.cloud",
  "channels": "Operation",
  "claims": {
    "aud": "https://management.core.windows.net/",
    "iss": "https://sts.windows.net/10000000-0000-4000-8000-000000000001/",
    "http://schemas.microsoft.com/claims/authnclassreference": "1",
    "http://schemas.microsoft.com/claims/authnmethodsreferences": "pwd",
    "appid": "00001111-aaaa-2222-bbbb-3333cccc4444",
    "appidacr": "0",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname": "Malfoy",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname": "Draco",
    "ipaddr": "203.0.113.66",
    "name": "Draco Malfoy",
    "http://schemas.microsoft.com/identity/claims/objectidentifier": "30000000-0000-4000-8000-001010011010",
    "puid": "1003200000000666",
    "http://schemas.microsoft.com/identity/claims/scope": "user_impersonation",
    "http://schemas.microsoft.com/identity/claims/tenantid": "10000000-0000-4000-8000-000000000001",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": "draco@fantasticlogs.cloud",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn": "draco@fantasticlogs.cloud",
    "http://schemas.microsoft.com/identity/claims/wids": "62e90394-69f5-4237-9190-012177145e10",
    "uti": "elev666AccessUtIDSampL",
    "ver": "1.0"
  },
  "correlationId": "90000000-0000-4000-8000-001010011010",
  "description": "",
  "eventDataId": "90000000-0000-4000-8000-001010011011",
  "eventName": {
    "value": "EndRequest",
    "localizedValue": "End request"
  },
  "category": {
    "value": "Administrative",
    "localizedValue": "Administrative"
  },
  "eventTimestamp": "2026-04-15T17:23:08.4715290Z",
  "level": "Informational",
  "operationId": "90000000-0000-4000-8000-001010011100",
  "operationName": {
    "value": "Microsoft.Authorization/elevateAccess/action",
    "localizedValue": "Assigns the caller to User Access Administrator role"
  },
  "resourceGroupName": "",
  "resourceProviderName": {
    "value": "Microsoft.Authorization",
    "localizedValue": "Microsoft.Authorization"
  },
  "resourceType": {
    "value": "Microsoft.Authorization",
    "localizedValue": "Microsoft.Authorization"
  },
  "resourceId": "/providers/Microsoft.Authorization",
  "status": {
    "value": "Succeeded",
    "localizedValue": "Succeeded"
  },
  "subStatus": {
    "value": "OK",
    "localizedValue": "OK (HTTP Status Code: 200)"
  },
  "submissionTimestamp": "2026-04-15T17:23:09.0218742Z",
  "subscriptionId": "",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "properties": {
    "requestbody": "{}",
    "eventCategory": "Administrative",
    "entity": "/providers/Microsoft.Authorization",
    "message": "Microsoft.Authorization/elevateAccess/action",
    "hierarchy": ""
  },
  "relatedEvents": []
}
```

### Sources

- [Azure RBAC: Elevate access to manage all Azure subscriptions and management groups](https://learn.microsoft.com/en-us/azure/role-based-access-control/elevate-access-global-admin)
- [Azure Monitor Activity Log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log-schema)
- [MITRE ATT&CK T1548.005](https://attack.mitre.org/techniques/T1548/005/)
- [MITRE ATT&CK T1098.003](https://attack.mitre.org/techniques/T1098/003/)
