---
title: Update Authorization Policy
description: "Modifies Microsoft Entra ID tenant-wide authorization settings, including default user app registration, guest invitation, and OAuth consent permissions."
tactics:
  - defense-impairment
  - privilege-escalation
techniques:
  - T1484
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID", "Authorization Policy"]
reviewNote: "Full audit reviewed: December 31, 2026 (Microsoft Learn Entra audit activities & Graph authorizationPolicy update docs; MITRE ATT&CK v19.1). Sample is synthetic; Entra Audit modifiedProperties keys for Update authorization policy await lab capture."
---

### Event

Updates Microsoft Entra ID's tenant-wide `authorizationPolicy` (`activityDisplayName: Update authorization policy`) or companion user OAuth consent policy (`Update policy` / `Set company information` / `Update consent policy`). Editable tenant guardrails include `defaultUserRolePermissions.allowedToCreateApps`, `allowedToReadOtherUsers`, `permissionGrantPoliciesAssigned` (allowing users to consent to unverified third-party OAuth apps), `allowInvitesFrom` (who can invite B2B external guests), and `guestUserRoleId` (guest directory read scope).

### Security Context

Loosening Entra's tenant-wide authorization or consent policy weakens centrally managed identity-tenant governance (`T1484` — Domain or Tenant Policy Modification): enabling `allowInvitesFrom: everyone` allows any compromised standard user to invite an external guest account; re-enabling `allowedToCreateApps: true` or relaxing user OAuth consent policies allows illicit consent-grant phishing (`Consent to application`) without admin approval; and raising `guestUserRoleId` expands directory visibility for external guests. Because tenant-wide authorization settings are hardened once and rarely relaxed, any modification outside a tracked IAM governance change requires immediate review.

### Log Source

Microsoft Entra directory audit logs (`category: AuthorizationPolicy`, `loggedByService: Core Directory`), with `activityDisplayName: Update authorization policy` and `operationType: Update` (in Log Analytics `AuditLogs`: `Category == "AuthorizationPolicy"` and `OperationName == "Update authorization policy"`—do not filter on `Category == "Policy"`). Monitor companion `Update policy` / consent policy changes in `AuditLogs`.

### Key Fields

| Field | Investigation value |
| --- | --- |
| `activityDisplayName` | Identifies modifications to tenant-wide Entra authorization controls (`Update authorization policy`, `Category: AuthorizationPolicy`). |
| `initiatedBy.user.userPrincipalName` | Administrator modifying tenant settings; verify Privileged Role Administrator or Global Administrator authorization (Security Administrator has read-only access to `authorizationPolicy`). |
| `initiatedBy.user.ipAddress` | Source IP of the actor; correlate with Entra sign-in logs. |
| `targetResources[].displayName` | Targeted policy object (`Authorization Policy`). |
| `targetResources[].modifiedProperties` | Before/after values for `DefaultUserRolePermissions.AllowedToCreateApps`, `AllowInvitesFrom`, `GuestUserRoleId`, and `PermissionGrantPoliciesAssigned`. |
| `correlationId` | Correlates tenant policy relaxation with subsequent guest invitations, app creations, or OAuth consents. |

### What to Investigate

1. Diff `oldValue` versus `newValue` inside `targetResources[].modifiedProperties` to identify weakened settings (`AllowInvitesFrom`, `AllowedToCreateApps`, `PermissionGrantPoliciesAssigned`, `GuestUserRoleId`, `AllowedToReadOtherUsers`).
2. Check for follow-on abuse exploiting the weakened defaults: [external user invitations](/events/azure-invite-external-user/), [new application registrations](/events/azure-add-application/), [OAuth app consents](/events/azure-consent-to-application/), or [cross-tenant access policy edits](/events/azure-update-cross-tenant-access-policy/).
3. Verify the actor's recent [interactive sign-in](/events/azure-entra-signinlogs-interactive/) and confirm whether an approved change ticket exists.
4. Revert unauthorized relaxations immediately via Microsoft Graph (`PATCH /policies/authorizationPolicy`).

### Sample Event

**Synthetic scenario.** Draco relaxes the tenant `Authorization Policy` to allow any user (`everyone`) to invite external guests and re-enables standard user application registration (`AllowedToCreateApps: true`). Exact `modifiedProperties` key casing remains unverified against a live lab capture.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000400000101_4C8B2_71829403",
  "category": "AuthorizationPolicy",
  "correlationId": "90000000-0000-4000-8000-000400000101",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Update authorization policy",
  "activityDateTime": "2026-04-15T19:48:11.2194022Z",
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
      "id": "60000000-0000-4000-8000-000044001101",
      "displayName": "Authorization Policy",
      "type": "Policy",
      "userPrincipalName": null,
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "AllowInvitesFrom",
          "oldValue": "[\"adminsAndGuestInviters\"]",
          "newValue": "[\"everyone\"]"
        },
        {
          "displayName": "DefaultUserRolePermissions.AllowedToCreateApps",
          "oldValue": "[false]",
          "newValue": "[true]"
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

- [Microsoft Graph: authorizationPolicy update](https://learn.microsoft.com/en-us/graph/api/authorizationpolicy-update?view=graph-rest-1.0)
- [Microsoft Entra audit log activity reference](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [MITRE ATT&CK T1484](https://attack.mitre.org/techniques/T1484/)
