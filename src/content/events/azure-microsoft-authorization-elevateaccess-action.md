---
title: Microsoft.Authorization-elevateAccess-Action
description: Global Admin elevates to User Access Administrator at root scope, granting control over
  all Azure subscriptions.
tactics:
  - privilege-escalation
techniques:
  - T1078.004
csp: Azure
service: Azure - Authorization
tags: ["Azure", "Authorization"]
---

### Event

Global Admin elevates to User Access Administrator at root scope, granting control over all Azure subscriptions.

### Security Context

- The elevateAccess API is a built-in Azure mechanism that grants a Global Admin the User Access Administrator role at the tenant root management group, providing full RBAC control over every subscription in the tenant.
- This is one of the most powerful privilege escalation actions in Azure — it bridges the gap between Entra ID (directory) and Azure Resource Manager (subscription) permissions, granting complete control over all Azure resources.

### Log Source

Azure Activity Log

### Sample Event
