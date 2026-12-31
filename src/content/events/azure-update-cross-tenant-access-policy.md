---
title: Update Cross-Tenant Access Policy
description: "Modifies Microsoft Entra ID cross-tenant access settings, including inbound MFA and device-compliance trust for external B2B partner tenants."
tactics:
  - defense-impairment
  - privilege-escalation
  - persistence
techniques:
  - T1484.002
  - T1556
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Cross-Tenant Access"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Entra audit activities reference & Sentinel CrossTenantAccessSettings rules; MITRE ATT&CK v19.1). Sample is synthetic; CrossTenantAccessSettings modifiedProperties JSON nesting awaits lab capture."
---

### Event

Updates partner-specific or tenant-wide default Microsoft Entra ID External Identities cross-tenant access settings. These settings govern inbound and outbound B2B collaboration, B2B direct connect, automatic redemption, and crucially whether your tenant trusts MFA, compliant-device, and hybrid Entra-joined claims asserted by an external partner tenant.

### Security Context

Tampering with cross-tenant trust settings creates a subtle cross-tenant MFA and device-compliance bypass (`T1484.002`, `T1556`). If an adversary adds a rogue external tenant they control and enables inbound `isMfaAccepted: true` and `isCompliantDeviceAccepted: true`, guest users from that tenant can satisfy your tenant's Conditional Access MFA/device requirements using claims minted in the attacker's tenant. Broadening outbound access rules can also facilitate data exfiltration to external Microsoft 365/Azure tenants. Legitimate B2B partner onboarding and multi-tenant organization (MTO) federation use the same operations.

### Log Source

Microsoft Entra directory audit logs (`category: CrossTenantAccessSettings`), logged when modifying default or partner-specific cross-tenant access policies (in Log Analytics `AuditLogs`: `Category == "CrossTenantAccessSettings"`—do not filter on `Category == "Policy"`). Exact Entra `activityDisplayName` (`OperationName`) values include `"Update a partner cross-tenant access setting"`, `"Add a partner to cross-tenant access setting"`, `"Update the company default cross-tenant access setting"`, `"Delete partner specific cross-tenant access setting"`, and `"Reset the cross-tenant access default setting"`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Exact cross-tenant policy operation (`Update a partner cross-tenant access setting`, `Add a partner to cross-tenant access setting`, `Update the company default cross-tenant access setting`, `Delete partner specific cross-tenant access setting`, `Reset the cross-tenant access default setting`; `Category: CrossTenantAccessSettings`). |
| `initiatedBy.user.userPrincipalName` | Actor modifying cross-tenant trust; verify Global Administrator or Security Administrator authority. |
| `initiatedBy.user.ipAddress` | Source IP of the administrator; correlate with Entra interactive sign-ins. |
| `targetResources[].id` | Partner external Entra tenant GUID (or policy ID for tenant-wide default changes; partner tenant IDs also appear in `modifiedProperties` under `displayName: "tenantId"`). |
| `targetResources[].modifiedProperties` | Before/after camelCase Graph policy JSON diffs (`tenantId`, `inboundTrust` [`isMfaAccepted`, `isCompliantDeviceAccepted`, `isHybridAzureADJoinedDeviceAccepted`], `b2bCollaborationInbound`, `b2bDirectConnectInbound`, and outbound rules). |
| `correlationId` | Correlates trust expansion with immediate B2B guest invitations or cross-tenant sign-ins. |

### What to Investigate

1. Identify the external partner tenant GUID in `targetResources[].id` and verify whether it belongs to an approved partner organization or multi-tenant estate.
2. Diff `oldValue` versus `newValue` inside `targetResources[].modifiedProperties`, paying special attention to `isMfaAccepted`, `isCompliantDeviceAccepted`, `isHybridAzureADJoinedDeviceAccepted`, and `automaticUserConsentSettings`.
3. Check for companion [external B2B guest invitations](/events/azure-invite-external-user/) from that partner tenant, [Conditional Access updates](/events/azure-update-conditional-access-policy/), or [domain federation changes](/events/azure-set-federation-settings-on-domain/).
4. Query [interactive user sign-ins](/events/azure-entra-signinlogs-interactive/) filtering on `HomeTenantId == "<partner-tenant-id>"` to see which external accounts subsequently authenticated and whether Conditional Access accepted foreign MFA claims.

### Sample Event

**Synthetic scenario.** The sample updates partner-specific cross-tenant access settings for an external tenant (`10000000-0000-4000-8000-000000000666`) to trust inbound MFA and compliant-device claims.

Exact field presence, `loggedByService` label, and `modifiedProperties` JSON nesting remain unverified against captured logs. Names and illustrative identifiers do not prove intent or downstream activity.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000200000051_7C1E3_44102938",
  "category": "CrossTenantAccessSettings",
  "correlationId": "90000000-0000-4000-8000-000200000051",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Update a partner cross-tenant access setting",
  "activityDateTime": "2026-04-15T18:12:41.9081142Z",
  "loggedByService": "Core Directory",
  "operationType": "Update",
  "initiatedBy": {
    "app": null,
    "user": {
      "id": "30000000-0000-4000-8000-001010011010",
      "displayName": "Draco Malfoy",
      "userPrincipalName": "draco@fantasticlogs.cloud",
      "ipAddress": "203.0.113.66"
    }
  },
  "targetResources": [
    {
      "id": "10000000-0000-4000-8000-000000000666",
      "displayName": "Malfoy Holdings External Tenant",
      "type": "Policy",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "tenantId",
          "oldValue": "\"10000000-0000-4000-8000-000000000666\"",
          "newValue": "\"10000000-0000-4000-8000-000000000666\""
        },
        {
          "displayName": "inboundTrust",
          "oldValue": "{\"isMfaAccepted\":false,\"isCompliantDeviceAccepted\":false,\"isHybridAzureADJoinedDeviceAccepted\":false}",
          "newValue": "{\"isMfaAccepted\":true,\"isCompliantDeviceAccepted\":true,\"isHybridAzureADJoinedDeviceAccepted\":false}"
        },
        {
          "displayName": "b2bCollaborationInbound",
          "oldValue": "{\"usersAndGroups\":{\"accessType\":\"blocked\",\"targets\":[{\"target\":\"AllUsers\",\"targetType\":\"user\"}]}}",
          "newValue": "{\"usersAndGroups\":{\"accessType\":\"allowed\",\"targets\":[{\"target\":\"AllUsers\",\"targetType\":\"user\"}]}}"
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
  ]
}
```

### Sources

- [Microsoft Entra: Configure cross-tenant access settings for B2B collaboration](https://learn.microsoft.com/en-us/entra/external-id/cross-tenant-access-settings-b2b-collaboration)
- [Microsoft Graph: crossTenantAccessPolicyConfigurationPartner update](https://learn.microsoft.com/en-us/graph/api/crosstenantaccesspolicyconfigurationpartner-update?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1484.002](https://attack.mitre.org/techniques/T1484/002/)
- [MITRE ATT&CK T1556](https://attack.mitre.org/techniques/T1556/)
