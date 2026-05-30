---
title: Add User
description: Creates a new user account in Microsoft Entra ID.
tactics:
  - persistence
techniques:
  - T1136.003
  - T1098
csp: Azure
service: Azure - Microsoft Entra ID
tags: ["Azure", "Microsoft Entra ID"]
---

### Event

Creates a new user account in Microsoft Entra ID.

### Security Context

- Account manipulation is a primary persistence technique, allowing adversaries to maintain access through modified permissions or credentials.
- Creating cloud accounts provides a durable backdoor that persists independently of any compromised user's credentials.

### Log Source

Entra ID Audit Logs

### Sample Event

Hermione (IAM admin) creates a new contractor user `luna@fantasticlogs.cloud` in Entra ID via the Microsoft Entra admin center. `loggedByService` is `Core Directory`, `operationType` is `Add`, and `targetResources[0]` carries the standard set of `modifiedProperties` Entra populates on user creation.

```json
{
  "id": "Directory_90000000-0000-4000-8000-000000000010_3F8AA_30277124",
  "category": "UserManagement",
  "correlationId": "90000000-0000-4000-8000-000000000010",
  "result": "success",
  "resultReason": "",
  "activityDisplayName": "Add user",
  "activityDateTime": "2026-04-15T14:08:42.1827341Z",
  "loggedByService": "Core Directory",
  "operationType": "Add",
  "tenantId": "10000000-0000-4000-8000-000000000001",
  "initiatedBy": {
    "app": null,
    "user": {
      "id": "30000000-0000-4000-8000-000000000001",
      "displayName": "Hermione Granger",
      "userPrincipalName": "hermione@fantasticlogs.cloud",
      "ipAddress": "198.51.100.42",
      "userType": "Member",
      "homeTenantId": "10000000-0000-4000-8000-000000000001",
      "homeTenantName": null
    }
  },
  "targetResources": [
    {
      "id": "30000000-0000-4000-8000-000000000111",
      "displayName": "Luna Lovegood",
      "type": "User",
      "userPrincipalName": "luna@fantasticlogs.cloud",
      "groupType": null,
      "modifiedProperties": [
        {
          "displayName": "AccountEnabled",
          "oldValue": "[]",
          "newValue": "[true]"
        },
        {
          "displayName": "DisplayName",
          "oldValue": "[]",
          "newValue": "[\"Luna Lovegood\"]"
        },
        {
          "displayName": "UserPrincipalName",
          "oldValue": "[]",
          "newValue": "[\"luna@fantasticlogs.cloud\"]"
        },
        {
          "displayName": "UserType",
          "oldValue": "[]",
          "newValue": "[\"Member\"]"
        },
        {
          "displayName": "Included Updated Properties",
          "oldValue": null,
          "newValue": "\"AccountEnabled, DisplayName, UserPrincipalName, UserType\""
        }
      ]
    }
  ],
  "additionalDetails": [
    {
      "key": "User-Agent",
      "value": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
    }
  ]
}
```
